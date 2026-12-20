package ackhandler

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

type recordedBBR struct {
	bbrController
	flushes  int
	neutered []protocol.PacketNumber
}

func (r *recordedBBR) OnAcksEnd(prior protocol.ByteCount, now monotime.Time) {
	r.flushes++
	r.bbrController.OnAcksEnd(prior, now)
}

func (r *recordedBBR) OnPacketNeutered(pn protocol.PacketNumber) {
	r.neutered = append(r.neutered, pn)
	r.bbrController.OnPacketNeutered(pn)
}

func testBBRHandler(rate congestion.Bandwidth) SentPacketHandler {
	return NewSentPacketHandlerWithPacingRate(0, 1280, utils.NewRTTStats(), &utils.ConnectionStats{}, true, true, congestion.AlgorithmNewReno, nil, protocol.PerspectiveClient, rate, nil, utils.DefaultLogger)
}

func sendBBRTestPacket(h SentPacketHandler, now monotime.Time) protocol.PacketNumber {
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceInitial)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 1280, false, false)
	return pn
}

func TestBBRSelectionAndECN(t *testing.T) {
	if _, ok := testBBRHandler(0).(*sentPacketHandler); !ok {
		t.Fatal("zero pacing rate did not select the default sender")
	}
	h := testBBRHandler(1_000_000).(*bbrPacketHandler)
	if h.enableECN || h.ecnTracker != nil || h.ECNMode(true) != protocol.ECNUnsupported {
		t.Fatal("BBRv1 advertised unsupported ECN behavior")
	}
}

func TestBBRAndPragueSelection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cc        congestion.Algorithm
		rate      congestion.Bandwidth
		enableECN bool
		wantECN   protocol.ECN
		wantCC    string
	}{
		{"NewReno", congestion.AlgorithmNewReno, 0, true, protocol.ECT0, "newreno"},
		{"Prague", congestion.AlgorithmPrague, 0, true, protocol.ECT1, "prague"},
		{"Prague without ECN", congestion.AlgorithmPrague, 0, false, protocol.ECNUnsupported, "newreno"},
		{"BBR overrides NewReno", congestion.AlgorithmNewReno, 1_000_000, true, protocol.ECNUnsupported, "bbr"},
		{"BBR overrides Prague", congestion.AlgorithmPrague, 1_000_000, true, protocol.ECNUnsupported, "bbr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log events.Recorder
			h := NewSentPacketHandlerWithPacingRate(
				0, 1280, utils.NewRTTStats(), &utils.ConnectionStats{}, true, tc.enableECN, tc.cc,
				nil, protocol.PerspectiveClient, tc.rate, &log, utils.DefaultLogger,
			)
			checkController := func(want string) {
				t.Helper()
				evs := log.Events(qlog.RecoveryParametersSet{})
				require.Len(t, evs, 1)
				require.Equal(t, want, evs[0].(qlog.RecoveryParametersSet).CongestionController)
				if bbr, ok := h.(*bbrPacketHandler); ok {
					require.Equal(t, "bbr", want)
					require.Implements(t, (*bbrController)(nil), bbr.congestion)
					require.Nil(t, bbr.ecnTracker)
				} else {
					require.NotEqual(t, "bbr", want)
				}
				log.Clear()
			}
			now := monotime.Now()
			h.DropPackets(protocol.EncryptionInitial, now)
			h.DropPackets(protocol.EncryptionHandshake, now)
			require.Equal(t, tc.wantECN, h.ECNMode(true))
			checkController(tc.wantCC)
			h.MigratedPath(now, 1200, false)
			require.Equal(t, protocol.ECNUnsupported, h.ECNMode(true))
			if tc.wantCC == "prague" {
				checkController("newreno")
			} else {
				checkController(tc.wantCC)
			}
			h.MigratedPath(now.Add(time.Second), 1280, true)
			checkController(tc.wantCC)
		})
	}
}

func TestBBRHandlerReorderedAcks(t *testing.T) {
	h := testBBRHandler(1000).(*bbrPacketHandler)
	now := monotime.Now()
	pn1 := sendBBRTestPacket(h, now)
	pn2 := sendBBRTestPacket(h, now.Add(time.Millisecond))
	for i, pn := range []protocol.PacketNumber{pn2, pn1} {
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Duration(100+i)*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
	}
	if h.bytesInFlight != 0 || h.congestion.GetCongestionWindow() != 34*1280 {
		t.Fatal("reordered ACKs lost a bandwidth sample")
	}
}

func TestBBRHandlerAckFlush(t *testing.T) {
	h := testBBRHandler(1_000_000).(*bbrPacketHandler)
	r := &recordedBBR{bbrController: h.controller()}
	h.congestion = r
	now := monotime.Now()
	pn := sendBBRTestPacket(h, now)
	ack := &wire.AckFrame{AckRanges: ackRanges(pn)}
	if _, err := h.ReceivedAck(ack, protocol.EncryptionInitial, now.Add(100*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if r.flushes != 1 {
		t.Fatalf("new ACK flushed %d times", r.flushes)
	}
	cwnd := h.congestion.GetCongestionWindow()
	if _, err := h.ReceivedAck(ack, protocol.EncryptionInitial, now.Add(101*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if r.flushes != 2 || h.congestion.GetCongestionWindow() != cwnd {
		t.Fatal("empty ACK batch was skipped or counted twice")
	}
}

func TestBBRHandlerLossTimer(t *testing.T) {
	h := testBBRHandler(10_000_000).(*bbrPacketHandler)
	r := &recordedBBR{bbrController: h.controller()}
	h.congestion = r
	now := monotime.Now()
	sendBBRTestPacket(h, now.Add(-time.Second))
	sendBBRTestPacket(h, now.Add(-10*time.Millisecond))
	pn := sendBBRTestPacket(h, now)
	_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.EncryptionInitial, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	before := r.flushes
	if err := h.OnLossDetectionTimeout(h.GetLossDetectionTimeout()); err != nil {
		t.Fatal(err)
	}
	if r.flushes != before+1 || h.bytesInFlight != 0 {
		t.Fatal("loss timer did not flush BBR")
	}
}

func TestBBRHandlerDiscardRetryAndMigration(t *testing.T) {
	h := testBBRHandler(1_000_000).(*bbrPacketHandler)
	r := &recordedBBR{bbrController: h.controller()}
	h.congestion = r
	now := monotime.Now()
	pn := sendBBRTestPacket(h, now)
	if !h.QueueProbePacket(protocol.PacketNumberSpaceInitial) || len(r.neutered) != 1 || r.neutered[0] != pn {
		t.Fatal("PTO removal did not discard its sample")
	}
	sendBBRTestPacket(h, now)
	h.DropPackets(protocol.EncryptionInitial, now)
	if len(r.neutered) != 2 || h.bytesInFlight != 0 {
		t.Fatal("key discard retained a sample")
	}
	h = testBBRHandler(1_000_000).(*bbrPacketHandler)
	sendBBRTestPacket(h, now.Add(-20*time.Millisecond))
	before := h.congestion
	h.ResetForRetry(now)
	if h.congestion == before || h.bytesInFlight != 0 {
		t.Fatal("Retry retained BBR state")
	}
	for _, path := range []struct {
		size      protocol.ByteCount
		enableECN bool
	}{{1200, false}, {1280, true}} {
		before := h.congestion
		h.MigratedPath(now, path.size, path.enableECN)
		if _, ok := h.congestion.(bbrController); !ok || h.congestion == before {
			t.Fatal("migration did not rebuild the BBR controller")
		}
		if h.maxPacingRate != 1_000_000 || h.maxDatagramSize != path.size || h.congestion.GetCongestionWindow() != 32*path.size {
			t.Fatal("migration lost BBR configuration")
		}
		if h.enableECN || h.ecnTracker != nil || h.ECNMode(true) != protocol.ECNUnsupported {
			t.Fatalf("migration enabled ECN for BBR (socket ECN support: %t)", path.enableECN)
		}
	}
}

func TestBBRHandlerSpuriousLossStats(t *testing.T) {
	h := testBBRHandler(10_000_000).(*bbrPacketHandler)
	start := monotime.Now()
	pns := make([]protocol.PacketNumber, 0, 20)
	for i := range 20 {
		pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		h.SentPacket(start.Add(time.Duration(i)*10*time.Millisecond), pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1000, false, false)
		pns = append(pns, pn)
	}

	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[0], pns[6])}, protocol.Encryption1RTT, start.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := h.connStats.PacketsLost.Load(); got != 3 {
		t.Fatalf("lost packets counted %d times, want 3", got)
	}
	if got := h.connStats.BytesLost.Load(); got != 3000 {
		t.Fatalf("lost bytes = %d, want 3000", got)
	}

	if _, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns[:7]...)}, protocol.Encryption1RTT, start.Add(1050*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got := h.connStats.PacketsLost.Load(); got != 0 {
		t.Fatalf("lost packets after late ACK = %d, want 0", got)
	}
	if got := h.connStats.BytesLost.Load(); got != 0 {
		t.Fatalf("lost bytes after late ACK = %d, want 0", got)
	}
}
