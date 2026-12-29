package ackhandler

import (
	"github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
	"github.com/quic-go/quic-go/qlogwriter"
)

type bbrController interface {
	congestion.SendAlgorithm
	congestion.HandleAggregatedAcks
	OnApplicationLimited(protocol.ByteCount)
	OnPacketNeutered(protocol.PacketNumber)
	RemoveObsoletePackets(protocol.PacketNumber)
}

type bbrPacketHandler struct {
	*sentPacketHandler
	maxDatagramSize protocol.ByteCount
}

var _ SentPacketHandler = &bbrPacketHandler{}

func NewSentPacketHandlerWithPacingRate(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	cc congestion.Algorithm,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	rate congestion.Bandwidth,
	tracer qlogwriter.Recorder,
	logger utils.Logger,
) SentPacketHandler {
	h := newSentPacketHandler(initialPN, initialMaxDatagramSize, rttStats, connStats, clientAddressValidated, enableECN, cc, ignorePacketsBelow, pers, rate, tracer, logger)
	if rate == 0 {
		return h
	}
	return &bbrPacketHandler{sentPacketHandler: h, maxDatagramSize: initialMaxDatagramSize}
}

func (h *sentPacketHandler) resetCongestionController(size protocol.ByteCount, prague bool) {
	if h.maxPacingRate > 0 {
		h.congestion = congestion.NewBbrSender(h.rttStats, size, h.maxPacingRate, func() protocol.ByteCount { return h.bytesInFlight }, h.connStats)
		return
	}
	h.congestion = congestion.NewRenoSender(h.rttStats, size, prague, h.qlogger)
}

func (h *bbrPacketHandler) controller() bbrController {
	return h.congestion.(bbrController)
}

func (h *bbrPacketHandler) OnApplicationLimited() {
	h.controller().OnApplicationLimited(h.bytesInFlight)
}

func (h *bbrPacketHandler) CanSendAckPing(now monotime.Time) bool {
	return h.congestion.CanSend(h.bytesInFlight) && h.congestion.HasPacingBudget(now)
}

func (h *bbrPacketHandler) ReceivedAck(ack *wire.AckFrame, level protocol.EncryptionLevel, now monotime.Time) (bool, error) {
	acked, err := h.sentPacketHandler.ReceivedAck(ack, level, now)
	if err == nil {
		h.controller().RemoveObsoletePackets(h.hist.FirstPacketNumber())
	}
	return acked, err
}

func (h *bbrPacketHandler) OnLossDetectionTimeout(now monotime.Time) error {
	if err := h.sentPacketHandler.OnLossDetectionTimeout(now); err != nil {
		return err
	}
	h.controller().RemoveObsoletePackets(h.hist.FirstPacketNumber())
	return nil
}

func (h *bbrPacketHandler) DropPackets(level protocol.EncryptionLevel, now monotime.Time) {
	for pn, p := range h.hist.Packets() {
		if p.EncryptionLevel == level {
			h.controller().OnPacketNeutered(pn)
		}
	}
	h.sentPacketHandler.DropPackets(level, now)
	h.controller().RemoveObsoletePackets(h.hist.FirstPacketNumber())
}

func (h *bbrPacketHandler) QueueProbePacket(space protocol.PacketNumberSpace) bool {
	pn, _ := h.hist.FirstOutstanding(space)
	if !h.sentPacketHandler.QueueProbePacket(space) {
		return false
	}
	h.controller().OnPacketNeutered(pn)
	return true
}

func (h *bbrPacketHandler) ResetForRetry(now monotime.Time) {
	h.sentPacketHandler.ResetForRetry(now)
	h.resetCongestionController(h.maxDatagramSize, false)
}

func (h *bbrPacketHandler) SetMaxDatagramSize(size protocol.ByteCount) {
	if size <= 0 {
		return
	}
	h.sentPacketHandler.SetMaxDatagramSize(size)
	h.maxDatagramSize = size
}

func (h *bbrPacketHandler) MigratedPath(now monotime.Time, size protocol.ByteCount, enableECN bool) {
	h.sentPacketHandler.MigratedPath(now, size, enableECN)
	h.maxDatagramSize = size
}
