package executionV3

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	goeth "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snowfork/snowbridge/relayer/chain/parachain"
	"github.com/snowfork/snowbridge/relayer/contracts"
	"github.com/snowfork/snowbridge/relayer/crypto/sr25519"
	"github.com/snowfork/snowbridge/relayer/relays/beacon/header/syncer/scale"
	"github.com/snowfork/snowbridge/relayer/relays/error_tracking"
	"github.com/snowfork/snowbridge/relayer/relays/gasestimator"
)

const testDeployBlock = 5

var (
	testRouter   = common.HexToAddress("0x00000000000000000000000000000000000000a1")
	testRouterV2 = common.HexToAddress("0x00000000000000000000000000000000000000a2")
	testRegistry = common.HexToAddress("0x00000000000000000000000000000000000000b2")
	testForeign  = common.HexToAddress("0x00000000000000000000000000000000000000c3")
	testChainID  = big.NewInt(11155111)
)

type txPos struct {
	blockHash common.Hash
	index     uint
}

type fakeChain struct {
	mu   sync.Mutex
	txs  map[txPos]*ethtypes.Transaction
	logs []ethtypes.Log

	// looseFilter makes FilterLogs ignore the query, as a careless node might.
	looseFilter bool
	// lagFrom makes FilterLogs return no logs from this block on, as a lagging node behind a
	// load balancer might, without an error. Zero is off.
	lagFrom uint64
	// mutateRPC edits the transaction JSON a node would return.
	mutateRPC func(m map[string]any)
	// finalized is the finalized head; zero leaves every refresh at the message's block.
	finalized uint64

	txErr   error
	logErr  error
	callErr error

	txFetches int
	queries   []goeth.FilterQuery
	calls     []uint64
}

func blockHashOf(block uint64) common.Hash { return common.BigToHash(new(big.Int).SetUint64(block)) }

func (c *fakeChain) CallContext(_ context.Context, result interface{}, method string, args ...interface{}) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if method != "eth_getTransactionByBlockHashAndIndex" {
		return fmt.Errorf("unexpected method %s", method)
	}
	c.txFetches++
	if c.txErr != nil {
		return c.txErr
	}
	pos := txPos{blockHash: args[0].(common.Hash), index: uint(args[1].(hexutil.Uint))}
	out := result.(*json.RawMessage)
	tx, ok := c.txs[pos]
	if !ok {
		*out = json.RawMessage("null")
		return nil
	}
	encoded, err := tx.MarshalJSON()
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(encoded, &m); err != nil {
		return err
	}
	m["blockHash"] = pos.blockHash
	m["transactionIndex"] = hexutil.Uint(pos.index)
	if c.mutateRPC != nil {
		c.mutateRPC(m)
	}
	*out, err = json.Marshal(m)
	return err
}

func (c *fakeChain) FilterLogs(_ context.Context, q goeth.FilterQuery) ([]ethtypes.Log, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queries = append(c.queries, q)
	if c.logErr != nil {
		return nil, c.logErr
	}
	var out []ethtypes.Log
	for _, l := range c.logs {
		if c.lagFrom != 0 && l.BlockNumber >= c.lagFrom {
			continue
		}
		if !c.looseFilter {
			if l.BlockNumber < q.FromBlock.Uint64() || l.BlockNumber > q.ToBlock.Uint64() {
				continue
			}
			if len(q.Addresses) == 1 && l.Address != q.Addresses[0] {
				continue
			}
			if len(q.Topics) == 1 && !slices.Contains(q.Topics[0], l.Topics[0]) {
				continue
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// CallContract answers relayer() from every well-formed RelayerChanged log, whatever FilterLogs shows.
func (c *fakeChain) CallContract(_ context.Context, msg goeth.CallMsg, blockNumber *big.Int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if *msg.To != testRegistry || !slices.Equal(msg.Data, relayerSelector) {
		return nil, fmt.Errorf("unexpected call to %s", msg.To.Hex())
	}
	c.calls = append(c.calls, blockNumber.Uint64())
	if c.callErr != nil {
		return nil, c.callErr
	}
	var last *keyChange
	for _, l := range c.logs {
		if l.Address != testRegistry || len(l.Topics) != 1 || l.Topics[0] != relayerChangedTopic || len(l.Data) != 32 || l.BlockNumber > blockNumber.Uint64() {
			continue
		}
		change := keyChange{block: l.BlockNumber, txIndex: l.TxIndex, logIndex: l.Index, key: common.BytesToAddress(l.Data)}
		if last == nil || last.before(change) {
			last = &change
		}
	}
	if last == nil {
		return make([]byte, 32), nil
	}
	return common.LeftPadBytes(last.key.Bytes(), 32), nil
}

func (c *fakeChain) HeaderByNumber(_ context.Context, number *big.Int) (*ethtypes.Header, error) {
	if number.Int64() != int64(rpc.FinalizedBlockNumber) {
		return nil, fmt.Errorf("unexpected header request for %s", number)
	}
	return &ethtypes.Header{Number: new(big.Int).SetUint64(c.finalized)}, nil
}

type world struct {
	t      *testing.T
	chain  *fakeChain
	filter *oursFilter
	nonce  uint64
	keyA   *ecdsa.PrivateKey
	keyB   *ecdsa.PrivateKey
	keyC   *ecdsa.PrivateKey
	other  *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	return key
}

func addr(key *ecdsa.PrivateKey) common.Address { return crypto.PubkeyToAddress(key.PublicKey) }

// newBareWorld has no constructor log; newWorld has key A set at the registry's deploy block.
func newBareWorld(t *testing.T) *world {
	w := &world{t: t, keyA: newKey(t), keyB: newKey(t), keyC: newKey(t), other: newKey(t)}
	w.chain = &fakeChain{txs: map[txPos]*ethtypes.Transaction{}}
	w.filter = w.newFilter()
	return w
}

func newWorld(t *testing.T) *world {
	w := newBareWorld(t)
	w.rotate(testDeployBlock, 0, 0, w.keyA)
	return w
}

func (w *world) config() GetcashConfig {
	return GetcashConfig{
		Enabled:             true,
		Registry:            testRegistry.Hex(),
		Routers:             []string{testRouter.Hex(), testRouterV2.Hex()},
		RegistryDeployBlock: testDeployBlock,
	}
}

func (w *world) newFilter() *oursFilter { return newOursFilter(w.config(), w.chain, testChainID) }

// rotate records a RelayerChanged log; logs are appended in call order, not sorted.
func (w *world) rotate(block uint64, txIndex, logIndex uint, to *ecdsa.PrivateKey) {
	w.rotateTo(block, txIndex, logIndex, addr(to))
}

func (w *world) rotateTo(block uint64, txIndex, logIndex uint, to common.Address) {
	w.chain.logs = append(w.chain.logs, ethtypes.Log{
		Address:     testRegistry,
		Topics:      []common.Hash{relayerChangedTopic},
		Data:        common.LeftPadBytes(to.Bytes(), 32),
		BlockNumber: block,
		TxIndex:     txIndex,
		Index:       logIndex,
	})
}

func (w *world) signTx(chainID *big.Int, key *ecdsa.PrivateKey) *ethtypes.Transaction {
	w.nonce++
	tx, err := ethtypes.SignTx(ethtypes.NewTx(&ethtypes.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     w.nonce,
		GasFeeCap: big.NewInt(1),
		GasTipCap: big.NewInt(1),
		Gas:       21000,
		To:        &testRouter,
	}), ethtypes.LatestSignerForChainID(chainID), key)
	require.NoError(w.t, err)
	return tx
}

// message makes a Gateway event for a transaction at (block, txIndex) and registers the
// transaction with the node. Positions must be unique within a test.
func (w *world) message(origin common.Address, signer *ecdsa.PrivateKey, block uint64, txIndex uint) *contracts.GatewayOutboundMessageAccepted {
	tx := w.signTx(testChainID, signer)
	ev := &contracts.GatewayOutboundMessageAccepted{
		Nonce: w.nonce,
		Payload: contracts.Payload{
			Origin:       origin,
			Value:        big.NewInt(0),
			ExecutionFee: big.NewInt(0),
			RelayerFee:   big.NewInt(0),
		},
		Raw: ethtypes.Log{TxHash: tx.Hash(), BlockHash: blockHashOf(block), BlockNumber: block, TxIndex: txIndex},
	}
	w.place(ev, tx)
	return ev
}

func (w *world) place(ev *contracts.GatewayOutboundMessageAccepted, tx *ethtypes.Transaction) {
	w.chain.txs[txPos{blockHash: ev.Raw.BlockHash, index: ev.Raw.TxIndex}] = tx
}

func (w *world) fromRouter(signer *ecdsa.PrivateKey, block uint64, txIndex uint) *contracts.GatewayOutboundMessageAccepted {
	return w.message(testRouter, signer, block, txIndex)
}

func TestOriginNotARouterIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.message(testForeign, w.keyA, 10, 0)

	assert.False(t, w.filter.isOurs(context.Background(), ev))
	assert.Zero(t, w.chain.txFetches, "origin is the cheap first filter, no transaction is fetched")
	assert.Empty(t, w.chain.queries)
}

func TestEveryConfiguredRouterIsAccepted(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	assert.True(t, w.filter.isOurs(ctx, w.message(testRouter, w.keyA, 10, 0)))
	assert.True(t, w.filter.isOurs(ctx, w.message(testRouterV2, w.keyA, 10, 1)))
	assert.False(t, w.filter.isOurs(ctx, w.message(testForeign, w.keyA, 10, 2)))
}

func TestRouterOriginSignedByStrangerIsNotOurs(t *testing.T) {
	w := newWorld(t)
	assert.False(t, w.filter.isOurs(context.Background(), w.fromRouter(w.other, 10, 0)))
}

func TestRouterOriginSignedByTriggerKeyIsOurs(t *testing.T) {
	w := newWorld(t)
	assert.True(t, w.filter.isOurs(context.Background(), w.fromRouter(w.keyA, 10, 0)))
}

type keyCase struct {
	name   string
	signer func(w *world) *ecdsa.PrivateKey
	block  uint64
	tx     uint
	ours   bool
}

func runKeyCases(t *testing.T, w *world, cases []keyCase, reverse bool) {
	t.Helper()
	events := make([]*contracts.GatewayOutboundMessageAccepted, len(cases))
	for i, c := range cases {
		events[i] = w.fromRouter(c.signer(w), c.block, c.tx)
	}
	order := make([]int, len(cases))
	for i := range order {
		order[i] = i
		if reverse {
			order[i] = len(cases) - 1 - i
		}
	}
	for _, i := range order {
		assert.Equal(t, cases[i].ours, w.filter.isOurs(context.Background(), events[i]), cases[i].name)
	}
}

func keyA(w *world) *ecdsa.PrivateKey  { return w.keyA }
func keyB(w *world) *ecdsa.PrivateKey  { return w.keyB }
func keyC(w *world) *ecdsa.PrivateKey  { return w.keyC }
func other(w *world) *ecdsa.PrivateKey { return w.other }

func TestRotationInBacklog(t *testing.T) {
	cases := []keyCase{
		{"old key long before the rotation", keyA, 10, 0, true},
		{"old key just before the rotation block", keyA, 19, 7, true},
		{"old key earlier in the rotation block", keyA, 20, 1, true},
		{"old key in the rotation transaction, key valid at its start", keyA, 20, 3, true},
		{"old key after the rotation in the same block", keyA, 20, 4, false},
		{"new key before the rotation in the same block", keyB, 20, 2, false},
		{"new key after the rotation in the same block", keyB, 20, 5, true},
		{"new key before the rotation block", keyB, 10, 1, false},
		{"old key in a later block", keyA, 21, 0, false},
		{"new key in a later block", keyB, 21, 1, true},
		{"stranger after the rotation", other, 30, 1, false},
	}
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%v", reverse), func(t *testing.T) {
			w := newWorld(t)
			w.rotate(20, 3, 0, w.keyB)
			runKeyCases(t, w, cases, reverse)
		})
	}
}

func TestSameBlockOrderingByTxIndex(t *testing.T) {
	w := newWorld(t)
	// Logged out of order on purpose: the history must sort by transaction index.
	w.rotate(50, 20, 0, w.keyC)
	w.rotate(50, 10, 0, w.keyB)

	runKeyCases(t, w, []keyCase{
		{"A before the first rotation", keyA, 50, 1, true},
		{"A in the first rotation transaction", keyA, 50, 10, true},
		{"A after the first rotation", keyA, 50, 11, false},
		{"B between the rotations", keyB, 50, 12, true},
		{"B in the second rotation transaction", keyB, 50, 20, true},
		{"B after the second rotation", keyB, 50, 21, false},
		{"C after the second rotation", keyC, 50, 22, true},
		{"C between the rotations", keyC, 50, 13, false},
	}, false)
}

func TestSameTransactionRotationsOrderedByLogIndex(t *testing.T) {
	w := newWorld(t)
	w.rotate(60, 2, 1, w.keyC)
	w.rotate(60, 2, 0, w.keyB)

	runKeyCases(t, w, []keyCase{
		{"C after both rotations", keyC, 60, 3, true},
		{"B after both rotations", keyB, 60, 4, false},
		{"A in the rotation transaction", keyA, 60, 2, true},
	}, false)
}

func TestMessageInDeployBlockAfterConstructorTx(t *testing.T) {
	w := newBareWorld(t)
	w.rotate(testDeployBlock, 2, 0, w.keyA)

	runKeyCases(t, w, []keyCase{
		{"before the constructor transaction", keyA, testDeployBlock, 1, false},
		{"in the constructor transaction", keyA, testDeployBlock, 2, false},
		{"after the constructor transaction", keyA, testDeployBlock, 3, true},
		{"stranger after the constructor transaction", other, testDeployBlock, 4, false},
	}, false)
}

func TestBlockBeforeRegistryDeploymentIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, testDeployBlock-1, 0)
	ours, err := w.filter.verdict(context.Background(), ev)
	require.NoError(t, err)
	assert.False(t, ours)
	assert.Empty(t, w.chain.queries)
}

func TestZeroTriggerKeyIsNeverOurs(t *testing.T) {
	w := newWorld(t)
	w.rotateTo(20, 0, 0, common.Address{})
	assert.False(t, w.filter.isOurs(context.Background(), w.fromRouter(w.keyA, 21, 0)))
}

func TestTransactionFetchErrorIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, 10, 0)

	w.chain.txErr = errors.New("connection reset")
	assert.False(t, w.filter.isOurs(context.Background(), ev))
	_, err := w.filter.verdict(context.Background(), ev)
	require.Error(t, err)

	w.chain.txErr = nil
	assert.True(t, w.filter.isOurs(context.Background(), ev), "the failure is not remembered")
}

func TestMissingTransactionIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, 10, 0)
	delete(w.chain.txs, txPos{blockHash: ev.Raw.BlockHash, index: ev.Raw.TxIndex})
	_, err := w.filter.verdict(context.Background(), ev)
	require.Error(t, err)
	assert.False(t, w.filter.isOurs(context.Background(), ev))
}

func TestTransactionAtThePositionMustBeTheLogsTransaction(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, 10, 0)
	// Another transaction signed by the trigger key sits at the position the log names.
	w.place(ev, w.signTx(testChainID, w.keyA))

	_, err := w.filter.verdict(context.Background(), ev)
	require.Error(t, err)
	assert.False(t, w.filter.isOurs(context.Background(), ev))
}

func TestPendingOrMovedTransactionIsNotOurs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{"pending, no block hash", func(m map[string]any) { m["blockHash"] = nil }},
		{"another block", func(m map[string]any) { m["blockHash"] = blockHashOf(99) }},
		{"another index", func(m map[string]any) { m["transactionIndex"] = hexutil.Uint(7) }},
		{"no index", func(m map[string]any) { delete(m, "transactionIndex") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			ev := w.fromRouter(w.keyA, 10, 0)
			w.chain.mutateRPC = tt.mutate
			_, err := w.filter.verdict(context.Background(), ev)
			require.Error(t, err)
			assert.False(t, w.filter.isOurs(context.Background(), ev))
		})
	}
}

func TestTriggerKeySignatureForAnotherChainIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, 10, 0)
	foreign := w.signTx(big.NewInt(1), w.keyA)
	w.place(ev, foreign)
	ev.Raw.TxHash = foreign.Hash()

	_, err := w.filter.verdict(context.Background(), ev)
	require.Error(t, err, "a typed transaction for another chain id has no valid signer here")
	assert.False(t, w.filter.isOurs(context.Background(), ev))
}

func TestLegacyTransactionSignerIsRecovered(t *testing.T) {
	w := newWorld(t)
	legacy, err := ethtypes.SignTx(ethtypes.NewTx(&ethtypes.LegacyTx{Nonce: 1, GasPrice: big.NewInt(1), Gas: 21000, To: &testRouter}), ethtypes.LatestSignerForChainID(testChainID), w.keyA)
	require.NoError(t, err)

	ev := w.fromRouter(w.keyA, 10, 0)
	w.place(ev, legacy)
	ev.Raw.TxHash = legacy.Hash()
	assert.True(t, w.filter.isOurs(context.Background(), ev))
}

func TestLogQueryErrorIsNotOurs(t *testing.T) {
	w := newWorld(t)
	ev := w.fromRouter(w.keyA, 10, 0)

	w.chain.logErr = errors.New("rate limited")
	assert.False(t, w.filter.isOurs(context.Background(), ev))
	_, err := w.filter.verdict(context.Background(), ev)
	require.Error(t, err)
	assert.Equal(t, uint64(testDeployBlock), w.filter.nextBlock, "a failed query leaves the history where it was")

	w.chain.logErr = nil
	assert.True(t, w.filter.isOurs(context.Background(), ev))
	assert.Equal(t, uint64(11), w.filter.nextBlock)
}

func TestHistoryRefreshPicksUpNewRotation(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	assert.True(t, w.filter.isOurs(ctx, w.fromRouter(w.keyA, 10, 0)))
	require.Len(t, w.chain.queries, 1)
	assert.Equal(t, uint64(5), w.chain.queries[0].FromBlock.Uint64())
	assert.Equal(t, uint64(10), w.chain.queries[0].ToBlock.Uint64())

	assert.True(t, w.filter.isOurs(ctx, w.fromRouter(w.keyA, 8, 0)), "an older block needs no new query")
	assert.Len(t, w.chain.queries, 1)

	w.rotate(30, 1, 0, w.keyB)
	assert.True(t, w.filter.isOurs(ctx, w.fromRouter(w.keyB, 31, 0)))
	assert.False(t, w.filter.isOurs(ctx, w.fromRouter(w.keyA, 31, 1)))
	require.Len(t, w.chain.queries, 2)
	assert.Equal(t, uint64(11), w.chain.queries[1].FromBlock.Uint64(), "only the new range is read")
	assert.Equal(t, uint64(31), w.chain.queries[1].ToBlock.Uint64())
}

func queryRanges(c *fakeChain) [][2]uint64 {
	var ranges [][2]uint64
	for _, q := range c.queries {
		ranges = append(ranges, [2]uint64{q.FromBlock.Uint64(), q.ToBlock.Uint64()})
	}
	return ranges
}

func TestLogQueriesAreChunked(t *testing.T) {
	w := newWorld(t)
	w.filter.logChunk = 3
	w.rotate(9, 1, 0, w.keyB)

	assert.True(t, w.filter.isOurs(context.Background(), w.fromRouter(w.keyB, 12, 0)))
	assert.Equal(t, [][2]uint64{{5, 7}, {8, 10}, {11, 12}}, queryRanges(w.chain))
}

func TestLogChunkIsConfigurable(t *testing.T) {
	w := newWorld(t)
	assert.Equal(t, uint64(defaultRegistryLogChunk), w.filter.logChunk)

	cfg := w.config()
	cfg.RegistryLogChunk = 4
	f := newOursFilter(cfg, w.chain, testChainID)
	assert.True(t, f.isOurs(context.Background(), w.fromRouter(w.keyA, 12, 0)))
	assert.Equal(t, [][2]uint64{{5, 8}, {9, 12}}, queryRanges(w.chain))
}

type failingLogs struct {
	*fakeChain
	failFrom uint64
}

func (f *failingLogs) FilterLogs(ctx context.Context, q goeth.FilterQuery) ([]ethtypes.Log, error) {
	if q.FromBlock.Uint64() >= f.failFrom {
		return nil, errors.New("rate limited")
	}
	return f.fakeChain.FilterLogs(ctx, q)
}

func TestFailedChunkKeepsEarlierChunks(t *testing.T) {
	w := newWorld(t)
	w.filter.logChunk = 3
	w.rotate(6, 1, 0, w.keyB)
	ev := w.fromRouter(w.keyB, 12, 0)

	w.filter.chain = &failingLogs{fakeChain: w.chain, failFrom: 8}
	assert.False(t, w.filter.isOurs(context.Background(), ev))
	assert.Equal(t, uint64(8), w.filter.readNext, "the first chunk is kept")
	assert.Equal(t, uint64(testDeployBlock), w.filter.nextBlock, "but not used before it is checked")
	require.Len(t, w.filter.read, 2)

	w.filter.chain = w.chain
	assert.True(t, w.filter.isOurs(context.Background(), ev))
	assert.Equal(t, [][2]uint64{{5, 7}, {8, 10}, {11, 12}}, queryRanges(w.chain), "the retry starts after the kept chunk")
}

// A node behind a load balancer can answer getLogs successfully but without the newest
// rotation. Kept, the history would refuse the new key's messages until a restart.
func TestIncompleteLogsAreReadAgain(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.rotate(30, 1, 0, w.keyB)
	w.chain.lagFrom = 20
	ev := w.fromRouter(w.keyB, 31, 0)

	assert.False(t, w.filter.isOurs(ctx, ev))
	assert.False(t, w.filter.isOurs(ctx, w.fromRouter(w.keyA, 31, 1)), "nor is the old key's")
	assert.Equal(t, uint64(testDeployBlock), w.filter.nextBlock)
	assert.Empty(t, w.filter.read, "the unchecked logs are dropped")

	w.chain.lagFrom = 0
	assert.True(t, w.filter.isOurs(ctx, ev), "the failed check was not remembered")
	assert.Equal(t, uint64(32), w.filter.nextBlock)
}

func TestHistoryIsReadToTheFinalizedHeadAndCheckedThere(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.chain.finalized = 40
	w.rotate(35, 0, 0, w.keyB)

	assert.True(t, w.filter.isOurs(ctx, w.fromRouter(w.keyA, 10, 0)))
	assert.Equal(t, [][2]uint64{{5, 40}}, queryRanges(w.chain))
	assert.Equal(t, []uint64{40}, w.chain.calls, "relayer() is read at a recent block, whose state every node keeps")

	assert.True(t, w.filter.isOurs(ctx, w.fromRouter(w.keyB, 36, 0)))
	assert.Len(t, w.chain.queries, 1, "a block below the head needs no new read")
}

func TestRelayerCallErrorIsNotOursAndKeepsTheReadLogs(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ev := w.fromRouter(w.keyA, 10, 0)

	w.chain.callErr = errors.New("missing trie node")
	assert.False(t, w.filter.isOurs(ctx, ev))
	assert.Equal(t, uint64(testDeployBlock), w.filter.nextBlock)

	w.chain.callErr = nil
	assert.True(t, w.filter.isOurs(ctx, ev))
	assert.Len(t, w.chain.queries, 1, "only the check is repeated")
	assert.Equal(t, []uint64{10, 10}, w.chain.calls)
}

func TestForeignWrongTopicAndOutOfRangeLogsAreIgnored(t *testing.T) {
	w := newWorld(t)
	w.chain.looseFilter = true
	hostile := common.LeftPadBytes(addr(w.other).Bytes(), 32)
	w.chain.logs = append(w.chain.logs,
		ethtypes.Log{Address: testForeign, Topics: []common.Hash{relayerChangedTopic}, Data: hostile, BlockNumber: 6},
		ethtypes.Log{Address: testRegistry, Topics: []common.Hash{crypto.Keccak256Hash([]byte("GuardianChanged(address)"))}, Data: hostile, BlockNumber: 6},
		ethtypes.Log{Address: testRegistry, Data: hostile, BlockNumber: 6},
		ethtypes.Log{Address: testRegistry, Topics: []common.Hash{relayerChangedTopic}, Data: hostile, BlockNumber: 500},
	)

	assert.False(t, w.filter.isOurs(context.Background(), w.fromRouter(w.other, 10, 0)))
	assert.True(t, w.filter.isOurs(context.Background(), w.fromRouter(w.keyA, 10, 1)))
}

func TestMalformedRelayerChangedLogIsNotOurs(t *testing.T) {
	good := common.LeftPadBytes(common.Address{1}.Bytes(), 32)
	tests := []struct {
		name   string
		topics []common.Hash
		data   []byte
	}{
		{"indexed argument", []common.Hash{relayerChangedTopic, common.BytesToHash(good)}, nil},
		{"short data", []common.Hash{relayerChangedTopic}, good[:31]},
		{"long data", []common.Hash{relayerChangedTopic}, append(slices.Clone(good), 0)},
		{"no data", []common.Hash{relayerChangedTopic}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.chain.logs = append(w.chain.logs, ethtypes.Log{Address: testRegistry, Topics: tt.topics, Data: tt.data, BlockNumber: 7})
			assert.False(t, w.filter.isOurs(context.Background(), w.fromRouter(w.keyA, 10, 0)))
		})
	}
}

func TestVerdictsAreCachedPerNonce(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ours := w.fromRouter(w.keyA, 10, 0)
	stranger := w.fromRouter(w.other, 10, 1)

	assert.True(t, w.filter.isOurs(ctx, ours))
	assert.False(t, w.filter.isOurs(ctx, stranger))
	fetches, queries := w.chain.txFetches, len(w.chain.queries)
	require.Equal(t, 2, fetches)

	for range 3 {
		assert.True(t, w.filter.isOurs(ctx, ours))
		assert.False(t, w.filter.isOurs(ctx, stranger))
	}
	assert.Equal(t, fetches, w.chain.txFetches, "neither a positive nor a negative answer is fetched again")
	assert.Len(t, w.chain.queries, queries)
	assert.True(t, w.filter.isOur(ours.Nonce))
	assert.False(t, w.filter.isOur(stranger.Nonce))
}

func TestForgetSettledNeverDropsAnswersAboveThePendingSet(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	settled := w.fromRouter(w.keyA, 10, 0)
	pending := w.fromRouter(w.keyA, 10, 1)
	newer := w.fromRouter(w.keyA, 10, 2)
	for _, ev := range []*contracts.GatewayOutboundMessageAccepted{settled, pending, newer} {
		require.True(t, w.filter.isOurs(ctx, ev))
	}

	w.filter.forgetSettled(nil)
	assert.True(t, w.filter.isOur(settled.Nonce), "an empty pending set forgets nothing")

	w.filter.forgetSettled([]uint64{pending.Nonce})
	assert.False(t, w.filter.isOur(settled.Nonce), "settled and below the highest pending")
	assert.True(t, w.filter.isOur(pending.Nonce))
	assert.True(t, w.filter.isOur(newer.Nonce), "above the scan's view, a newer catch-up pass may still need it")
}

func TestNegativeAnswersArePrunedToo(t *testing.T) {
	w := newWorld(t)
	stranger := w.fromRouter(w.other, 10, 0)
	pending := w.fromRouter(w.keyA, 10, 1)
	w.filter.isOurs(context.Background(), stranger)

	w.filter.forgetSettled([]uint64{pending.Nonce})
	w.filter.verdictsMu.Lock()
	defer w.filter.verdictsMu.Unlock()
	assert.NotContains(t, w.filter.verdicts, stranger.Nonce)
}

func TestStartOursFilter(t *testing.T) {
	ctx := context.Background()
	newRelay := func(w *world, cfg GetcashConfig) *Relay {
		r := NewRelay(&Config{Getcash: cfg}, sr25519.Alice())
		r.chainID = testChainID
		return r
	}

	t.Run("constructor log at the deploy block", func(t *testing.T) {
		w := newWorld(t)
		r := newRelay(w, w.config())
		require.NoError(t, r.startOursFilter(ctx, w.chain))
		assert.NotNil(t, r.ours)
	})
	t.Run("no log at the deploy block", func(t *testing.T) {
		w := newBareWorld(t)
		r := newRelay(w, w.config())
		err := r.startOursFilter(ctx, w.chain)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no RelayerChanged log")
		assert.Nil(t, r.ours)
	})
	t.Run("log at another block", func(t *testing.T) {
		w := newBareWorld(t)
		w.rotate(testDeployBlock+1, 0, 0, w.keyA)
		r := newRelay(w, w.config())
		require.Error(t, r.startOursFilter(ctx, w.chain))
	})
	t.Run("log from another address", func(t *testing.T) {
		w := newBareWorld(t)
		w.chain.looseFilter = true
		w.chain.logs = append(w.chain.logs, ethtypes.Log{
			Address: testForeign, Topics: []common.Hash{relayerChangedTopic},
			Data: common.LeftPadBytes(addr(w.keyA).Bytes(), 32), BlockNumber: testDeployBlock,
		})
		r := newRelay(w, w.config())
		require.Error(t, r.startOursFilter(ctx, w.chain))
	})
	t.Run("rpc error", func(t *testing.T) {
		w := newWorld(t)
		w.chain.logErr = errors.New("connection reset")
		r := newRelay(w, w.config())
		require.Error(t, r.startOursFilter(ctx, w.chain))
	})
	t.Run("malformed constructor log", func(t *testing.T) {
		w := newBareWorld(t)
		w.chain.logs = append(w.chain.logs, ethtypes.Log{
			Address: testRegistry, Topics: []common.Hash{relayerChangedTopic}, BlockNumber: testDeployBlock,
		})
		r := newRelay(w, w.config())
		require.Error(t, r.startOursFilter(ctx, w.chain))
	})
}

func TestGetcashConfigValidation(t *testing.T) {
	valid := GetcashConfig{
		Enabled:             true,
		Registry:            testRegistry.Hex(),
		Routers:             []string{testRouter.Hex(), testRouterV2.Hex()},
		RegistryDeployBlock: 7,
	}
	zero := common.Address{}.Hex()

	tests := []struct {
		name   string
		mutate func(c *GetcashConfig)
		errMsg string
	}{
		{"valid", func(c *GetcashConfig) {}, ""},
		{"off with zero placeholders", func(c *GetcashConfig) {
			*c = GetcashConfig{Registry: zero, Routers: []string{zero}}
		}, ""},
		{"registry missing", func(c *GetcashConfig) { c.Registry = "" }, "registry"},
		{"registry not hex", func(c *GetcashConfig) { c.Registry = "0xnothex" }, "registry"},
		{"registry zero", func(c *GetcashConfig) { c.Registry = zero }, "registry"},
		{"no routers", func(c *GetcashConfig) { c.Routers = nil }, "routers"},
		{"router not hex", func(c *GetcashConfig) { c.Routers = []string{testRouter.Hex(), "nope"} }, "routers"},
		{"second router zero", func(c *GetcashConfig) { c.Routers = []string{testRouter.Hex(), zero} }, "routers"},
		{"deploy block missing", func(c *GetcashConfig) { c.RegistryDeployBlock = 0 }, "registry-deploy-block"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid
			tt.mutate(&c)
			err := Config{Getcash: c}.validateGetcash()
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

func TestGetcashRequiresV1Disabled(t *testing.T) {
	w := newWorld(t)
	v1 := SourceConfig{ChannelID: ChannelID{1}}

	require.Error(t, Config{Source: v1, Getcash: w.config()}.validateGetcash())
	require.NoError(t, Config{Source: v1}.validateGetcash(), "V1 is untouched while the mode is off")
	require.NoError(t, Config{Getcash: w.config()}.validateGetcash())
}

func captureLogs(t *testing.T) *logtest.Hook {
	hook := logtest.NewGlobal()
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
	return hook
}

func errorEvents(hook *logtest.Hook) []string {
	var out []string
	for _, e := range hook.AllEntries() {
		if e.Level == log.ErrorLevel {
			if event, ok := e.Data["event"].(string); ok {
				out = append(out, event)
			}
		}
	}
	return out
}

func newOursRelay(w *world, cfg *Config) *Relay {
	r := NewRelay(cfg, sr25519.Alice())
	r.ours = w.filter
	return r
}

func testInboundMsg() *parachain.MessageV3 {
	return &parachain.MessageV3{Proof: parachain.ProofV2{
		ReceiptProof:   &parachain.ProofDataV2{},
		ExecutionProof: scale.HeaderUpdatePayload{ExecutionHeader: scale.VersionedExecutionPayloadHeader{Gloas: []byte{1}}},
	}}
}

// failingEstimator is an estimator binary whose Asset Hub dry-run always fails.
func failingEstimator(t *testing.T) gasestimator.Config {
	script := filepath.Join(t.TempDir(), "estimator.sh")
	body := `#!/bin/sh
echo '{"bridge_hub":{"delivery_fee_in_ether":0},"beneficiaries":[],"asset_hub_dry_run_success":false,"asset_hub_dry_run_error":"FailedToTransactAsset"}'
`
	require.NoError(t, os.WriteFile(script, []byte(body), 0o700))
	return gasestimator.Config{Enabled: true, BinaryPath: script, AssetHubURL: "ah", BridgeHubURL: "bh"}
}

func TestSwitchOffChangesNothing(t *testing.T) {
	w := newWorld(t)
	t.Setenv("PROFITABILITY_MAX_DELAY_SECS", "0")
	ctx := context.Background()
	r := NewRelay(&Config{MinMessageRelayerFeeWei: "1000000"}, nil)
	r.chainID = testChainID

	// The chain is offered to the startup hook, the only place that could attach it.
	require.NoError(t, r.startOursFilter(ctx, w.chain))
	require.Nil(t, r.ours)

	// A message that would be ours, and one that would not: upstream gates decide both.
	for _, ev := range []*contracts.GatewayOutboundMessageAccepted{
		w.fromRouter(w.keyA, 10, 0),
		w.message(testForeign, w.other, 10, 1),
	} {
		assert.True(t, r.admitMessage(ctx, ev), "upstream screens nothing here")
		assert.False(t, r.isOurMessage(ev))
		assert.False(t, r.passesStaticFeeFloor(ev), "upstream fee floor applies")
		_, _, ok, err := r.checkV2Profitable(ctx, ev, nil, "", 100)
		require.NoError(t, err)
		assert.False(t, ok, "upstream profitability gate applies")
	}
	assert.Zero(t, w.chain.txFetches)
	assert.Empty(t, w.chain.queries, "no registry read, no startup check")
}

func TestSwitchOffStillDeadLettersCandidateErrors(t *testing.T) {
	store, err := error_tracking.NewDeadNonceStore(filepath.Join(t.TempDir(), "dead.json"))
	require.NoError(t, err)
	r := NewRelay(&Config{}, nil)
	r.deadNonces = store

	require.NoError(t, r.handleCandidateError(9, errors.New("permanent")))
	assert.True(t, r.deadNonces.IsDead(9))
}

func TestSwitchOnSkipsMessagesThatAreNotOurs(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ctx := context.Background()

	stranger := w.fromRouter(w.other, 10, 0)
	foreignOrigin := w.message(testForeign, w.keyA, 10, 1)
	ours := w.fromRouter(w.keyA, 10, 2)

	assert.False(t, r.admitMessage(ctx, stranger))
	assert.False(t, r.admitMessage(ctx, foreignOrigin))
	assert.True(t, r.admitMessage(ctx, ours))
	assert.False(t, r.isOurMessage(stranger))
	assert.True(t, r.isOurMessage(ours))
}

func TestSwitchOnTreatsRPCErrorsAsNotOurs(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	hook := captureLogs(t)
	ev := w.fromRouter(w.keyA, 10, 0)

	w.chain.txErr = errors.New("connection reset")
	assert.False(t, r.admitMessage(context.Background(), ev))
	assert.False(t, r.isOurMessage(ev))
	found := false
	for _, e := range hook.AllEntries() {
		found = found || e.Data["event"] == eventOursCheckFailed
	}
	assert.True(t, found, "the failed check is logged")
}

func TestOurMessagesBypassFeeAndProfitabilityChecks(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{MinMessageRelayerFeeWei: "1000000000000000000"})
	ev := w.fromRouter(w.keyA, 10, 0)

	assert.False(t, r.passesStaticFeeFloor(ev), "not yet screened, the floor applies")
	require.True(t, r.admitMessage(context.Background(), ev))
	assert.True(t, r.passesStaticFeeFloor(ev), "the floor is skipped for ours")

	_, econ, ok, err := r.checkV2Profitable(context.Background(), ev, nil, "", 11)
	require.NoError(t, err)
	assert.True(t, ok)
	require.NotNil(t, econ)
	assert.True(t, econ.coversOwnDelivery())
	// selectProfitableBatch needs a live writer to run, so this mirrors its keep rule: a V2
	// call with pastMaxDelay stays in an unprofitable batch.
	assert.True(t, econ.pastMaxDelay)
	assert.False(t, v2BatchCoversCost([]batchCall{{v2: econ}}, big.NewInt(100)), "the batch is unprofitable")
}

func TestPruneDeferredForgetsSettledOurNonces(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ev := w.fromRouter(w.keyA, 10, 0)
	next := w.fromRouter(w.keyA, 10, 1)
	require.True(t, r.admitMessage(context.Background(), ev))

	r.pruneDeferred([]uint64{ev.Nonce})
	assert.True(t, r.isOurMessage(ev))
	r.pruneDeferred([]uint64{next.Nonce})
	assert.False(t, r.isOurMessage(ev))
}

// The worker scan prunes with the pending set of its older view while catch-up, under the same
// read lock, has just answered for a newer nonce. The answer must survive, or catch-up prices
// our message by the upstream path and can dead-letter it.
func TestScanPruneDoesNotStripCatchUpsAnswerBeforePricing(t *testing.T) {
	t.Setenv("PROFITABILITY_MAX_DELAY_SECS", "0")
	ctx := context.Background()
	w := newWorld(t)
	store, err := error_tracking.NewDeadNonceStore(filepath.Join(t.TempDir(), "dead.json"))
	require.NoError(t, err)
	r := newOursRelay(w, &Config{GasEstimation: failingEstimator(t)})
	r.deadNonces = store
	hook := captureLogs(t)

	scanPending := w.fromRouter(w.keyA, 10, 0)
	catchUpOnly := w.fromRouter(w.keyA, 10, 1)
	require.True(t, r.admitMessage(ctx, scanPending))
	require.True(t, r.admitMessage(ctx, catchUpOnly), "catch-up answers for a nonce above the scan's ethNonce")

	r.pruneDeferred([]uint64{scanPending.Nonce})

	_, _, ok, err := r.checkV2Profitable(ctx, catchUpOnly, testInboundMsg(), "0xsource", 1_000_000)
	require.NoError(t, err, "no upstream dead-letter path")
	assert.False(t, ok)
	assert.Equal(t, []string{eventOursDryRunFailed}, errorEvents(hook))
	assert.False(t, r.deadNonces.IsDead(catchUpOnly.Nonce))
}

func TestOurCandidateErrorsAreAlertedNotDeadLettered(t *testing.T) {
	w := newWorld(t)
	store, err := error_tracking.NewDeadNonceStore(filepath.Join(t.TempDir(), "dead.json"))
	require.NoError(t, err)
	r := newOursRelay(w, &Config{})
	r.deadNonces = store
	hook := captureLogs(t)

	ours := w.fromRouter(w.keyA, 10, 0)
	require.True(t, r.admitMessage(context.Background(), ours))
	permanent := fmt.Errorf("%w: FailedToTransactAsset", ErrAssetHubDryRunRejected)

	require.NoError(t, r.handleCandidateError(ours.Nonce, permanent))
	assert.False(t, r.deadNonces.IsDead(ours.Nonce))
	assert.Equal(t, []string{eventOursCandidateError}, errorEvents(hook))
	assert.True(t, r.isDeferred(ours.Nonce, time.Now()), "backed off, not retried every round")

	r.pruneDeferred([]uint64{ours.Nonce + 1})
	require.False(t, r.isOurMessage(ours), "a scan forgot the answer while catch-up still held the candidate")
	require.NoError(t, r.handleCandidateError(ours.Nonce, permanent))
	assert.False(t, r.deadNonces.IsDead(ours.Nonce), "with the mode on every candidate passed the gate, so it is still ours")

	transient := errors.New("connection timeout")
	require.Error(t, r.handleCandidateError(ours.Nonce, fmt.Errorf("gas estimation: %w", transient)), "transient errors still propagate")
}

func TestOurFailuresBackOffUpToAnHour(t *testing.T) {
	w := newWorld(t)
	ours := w.fromRouter(w.keyA, 10, 0)
	require.True(t, w.filter.isOurs(context.Background(), ours))

	var got []time.Duration
	for range 8 {
		got = append(got, w.filter.nextRetry(ours.Nonce))
	}
	m := time.Minute
	assert.Equal(t, []time.Duration{2 * m, 4 * m, 8 * m, 16 * m, 32 * m, time.Hour, time.Hour, time.Hour}, got)

	w.filter.forgetSettled([]uint64{ours.Nonce + 1})
	w.filter.verdictsMu.Lock()
	defer w.filter.verdictsMu.Unlock()
	assert.NotContains(t, w.filter.failures, ours.Nonce, "settled nonces are forgotten")
}

func TestOurFailedDeliveryIsAlertedAndHeldBackPastMaxDelay(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ctx := context.Background()
	hook := captureLogs(t)
	ours := w.fromRouter(w.keyA, 10, 0)
	stranger := w.fromRouter(w.other, 10, 1)
	require.True(t, r.admitMessage(ctx, ours))
	require.False(t, r.admitMessage(ctx, stranger))
	const longAfter = 1_000_000
	require.True(t, v2PastMaxDelay(ours, longAfter))

	now := time.Now()
	r.ourDeliveryFailed(ours.Nonce, "the submit failed inside force_batch")
	r.ourDeliveryFailed(stranger.Nonce, "the submit failed inside force_batch")
	assert.Equal(t, []string{eventOursDeliveryFailed}, errorEvents(hook), "only ours is alerted")
	assert.False(t, r.isDeferred(stranger.Nonce, now), "and only ours is backed off")

	assert.True(t, r.deferralHolds(ours, now, longAfter), "however old")
	assert.False(t, r.deferralHolds(ours, now.Add(ourFirstRetry+time.Second), longAfter), "until the back-off ends")

	r.deferNonce(stranger.Nonce, now.Add(time.Hour))
	assert.False(t, r.deferralHolds(stranger, now, longAfter), "upstream: a deferral ends at max delay")
	assert.True(t, r.deferralHolds(stranger, now, 11))
}

func TestSwitchOffNeitherBacksOffNorDropsNonces(t *testing.T) {
	w := newWorld(t)
	r := NewRelay(&Config{}, nil)
	ev := w.fromRouter(w.keyA, 10, 0)

	r.ourDeliveryFailed(ev.Nonce, "failed")
	assert.False(t, r.isDeferred(ev.Nonce, time.Now()))
	assert.Equal(t, []uint64{1, 2}, r.withoutForeign([]uint64{1, 2}))
}

func TestNoncesAnsweredAsNotOursCostNoEventLookups(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ctx := context.Background()
	ours := w.fromRouter(w.keyA, 10, 0)
	stranger := w.fromRouter(w.other, 10, 1)
	require.True(t, r.admitMessage(ctx, ours))
	require.False(t, r.admitMessage(ctx, stranger))
	unknown := stranger.Nonce + 1

	assert.Equal(t, []uint64{ours.Nonce, unknown}, r.withoutForeign([]uint64{ours.Nonce, stranger.Nonce, unknown}))
}

func TestOurDryRunVerdicts(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ev := w.fromRouter(w.keyA, 10, 0)
	yes, no := true, false
	reason := "FailedToTransactAsset"

	tests := []struct {
		name     string
		estimate *gasestimator.GasEstimate
		err      error
		ok       bool
		alert    bool
	}{
		{"accepted", &gasestimator.GasEstimate{AssetHubDryRunSuccess: &yes, Beneficiaries: []string{"x"}}, nil, true, false},
		{"asset hub rejected", &gasestimator.GasEstimate{AssetHubDryRunSuccess: &no, AssetHubDryRunError: &reason}, nil, false, true},
		{"older binary, combined result failed", &gasestimator.GasEstimate{}, nil, false, true},
		{"estimator failed permanently", nil, errors.New("exec failed"), false, true},
		{"no estimate", nil, nil, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook := captureLogs(t)
			beneficiaries, econ, ok, err := r.judgeOurEstimate(ev, tt.estimate, tt.err)
			require.NoError(t, err, "never an error that would dead-letter the nonce")
			assert.Equal(t, tt.ok, ok)
			if tt.ok {
				assert.Equal(t, []string{"x"}, beneficiaries)
				require.NotNil(t, econ)
				assert.True(t, econ.pastMaxDelay)
				assert.Empty(t, errorEvents(hook))
				return
			}
			assert.Nil(t, econ)
			assert.Equal(t, []string{eventOursDryRunFailed}, errorEvents(hook))
		})
	}
}

func TestTransientEstimatorErrorsPropagateLikeUpstream(t *testing.T) {
	w := newWorld(t)
	r := newOursRelay(w, &Config{})
	ev := w.fromRouter(w.keyA, 10, 0)
	hook := captureLogs(t)

	transient := errors.New("connection timeout")
	require.True(t, error_tracking.IsTransientError(transient))
	_, _, ok, err := r.judgeOurEstimate(ev, nil, transient)
	require.Error(t, err)
	assert.False(t, ok)
	assert.True(t, error_tracking.IsTransientError(err), "handleCandidateError returns it, not alert and defer")
	assert.Empty(t, errorEvents(hook))
}

// A stub estimator binary drives the real checkV2Profitable path end to end.
func TestAssetHubDryRunFailureAlertsForOursAndDeadLettersForOthers(t *testing.T) {
	t.Setenv("PROFITABILITY_MAX_DELAY_SECS", "0")
	ctx := context.Background()
	msg := testInboundMsg()

	t.Run("ours", func(t *testing.T) {
		w := newWorld(t)
		r := newOursRelay(w, &Config{GasEstimation: failingEstimator(t)})
		hook := captureLogs(t)
		ev := w.fromRouter(w.keyA, 10, 0)
		require.True(t, r.admitMessage(ctx, ev))

		_, _, ok, err := r.checkV2Profitable(ctx, ev, msg, "0xsource", 1_000_000)
		require.NoError(t, err, "no dead-letter even long past the hold period")
		assert.False(t, ok, "not delivered while the dry-run fails")
		assert.Equal(t, []string{eventOursDryRunFailed}, errorEvents(hook))
	})

	t.Run("not ours, switch off", func(t *testing.T) {
		w := newWorld(t)
		r := NewRelay(&Config{GasEstimation: failingEstimator(t)}, sr25519.Alice())
		ev := w.fromRouter(w.keyA, 10, 0)

		_, _, ok, err := r.checkV2Profitable(ctx, ev, msg, "0xsource", 1_000_000)
		assert.False(t, ok)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrAssetHubDryRunRejected), "upstream dead-letters it")
	})
}

// The scan loops cannot run without a Bridge Hub connection, so this pins their shape: a message
// that is not ours is skipped by an `if !r.admitMessage(...) { continue }` before it can become a
// candidate, which is what keeps it away from buildCandidate (beacon proofs, includeBeacon) and
// handleCandidateError.
func TestNotOursIsSkippedBeforeAnyCandidateWork(t *testing.T) {
	for _, tt := range []struct{ file, fn string }{
		{"main.go", "doScanAndBatchRelay"},
		{"catchup.go", "collectV2ForCatchUp"},
	} {
		t.Run(tt.fn, func(t *testing.T) {
			fn := parseFunc(t, tt.file, tt.fn)

			var gate token.Pos
			var firstCandidateWork token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.IfStmt:
					not, ok := n.Cond.(*ast.UnaryExpr)
					if !ok || not.Op != token.NOT || len(n.Body.List) != 1 {
						return true
					}
					call, ok := not.X.(*ast.CallExpr)
					branch, isBranch := n.Body.List[0].(*ast.BranchStmt)
					if ok && isBranch && branch.Tok == token.CONTINUE && selectorName(call) == "admitMessage" {
						gate = n.Pos()
					}
				case *ast.CallExpr:
					switch selectorName(n) {
					case "buildCandidate", "handleCandidateError":
						if firstCandidateWork == 0 || n.Pos() < firstCandidateWork {
							firstCandidateWork = n.Pos()
						}
					}
				}
				return true
			})
			require.NotZero(t, gate, "the admitMessage gate is missing")
			require.NotZero(t, firstCandidateWork)
			assert.Less(t, int(gate), int(firstCandidateWork), "the gate must come before any candidate work")
		})
	}
}

// Both loops drop the nonces answered as not ours before looking up events, and defer through
// deferralHolds, which keeps our back-off past max delay.
func TestScanLoopsUseTheOursHooks(t *testing.T) {
	for _, tt := range []struct{ file, fn string }{
		{"main.go", "doScanAndBatchRelay"},
		{"catchup.go", "collectV2ForCatchUp"},
	} {
		t.Run(tt.fn, func(t *testing.T) {
			fn := parseFunc(t, tt.file, tt.fn)
			drop, lookup := firstCall(fn, "withoutForeign"), firstCall(fn, "findEvents")
			require.NotZero(t, drop, "withoutForeign is missing")
			require.NotZero(t, lookup)
			assert.Less(t, int(drop), int(lookup))
			assert.NotZero(t, firstCall(fn, "deferralHolds"))
			assert.Zero(t, firstCall(fn, "isDeferred"), "a direct isDeferred would end our back-off at max delay")
		})
	}
}

func parseFunc(t *testing.T, path, name string) *ast.FuncDecl {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == name {
			return f
		}
	}
	t.Fatalf("%s not found in %s", name, path)
	return nil
}

func firstCall(fn *ast.FuncDecl, name string) token.Pos {
	var first token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && selectorName(call) == name && (first == 0 || call.Pos() < first) {
			first = call.Pos()
		}
		return true
	})
	return first
}

func selectorName(call *ast.CallExpr) string {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return ""
}
