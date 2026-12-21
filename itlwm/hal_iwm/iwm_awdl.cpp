// SPDX-License-Identifier: GPL-2.0-only
// Experimental AWDL coexistence (P2P_DEVICE MAC + Time Event + RX/TX bridge) for Intel 8000-series
// (hal_iwm / ItlIwm, e.g. Intel Dual Band Wireless-AC 8260 8086:24F3, iwm-8000C-36.ucode).
//
// Strictly opt-in via boot-arg `-iwmawdltest` (and disabled by `-iwmawdloff` or `-itlawdloff`) so
// default 2.4/5 GHz STA Wi-Fi operation is completely untouched when testing is off.

#include "ItlIwm.hpp"
#include <ItlAWDLTargets.hpp>
#include <AWDLFrameBuilder.hpp>
#include <AWDLFrameParser.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLElection.hpp>
#include <AWDLProbePolicy.hpp>
#include <AWDLTxBurst.hpp>

static_assert(ItlIwmAC8260::awdlVht80CtrlPos(149) == IWM_PHY_VHT_CTRL_POS_2_BELOW, "ch 149 VHT80 ctrl_pos drift");
static_assert(ItlIwmAC8260::awdlVht80CtrlPos(44) == IWM_PHY_VHT_CTRL_POS_1_ABOVE, "ch 44 VHT80 ctrl_pos drift");
static_assert(RATE_MCS_HT_MSK == (1U << 8) && RATE_MCS_SGI_MSK == (1U << 13) &&
              RATE_MCS_ANT_POS == 14, "hal_iwm rate mask drift");
static_assert(IWL_RATE_12M_PLCP == 5 && IWL_RATE_24M_PLCP == 9 && IWL_RATE_36M_PLCP == 11 && IWL_RATE_54M_PLCP == 3, "hal_iwm OFDM PLCP drift");
static_assert(IWL_RATE_HT_SISO_MCS_7_PLCP == 7 && IWL_RATE_HT_MIMO2_MCS_7_PLCP == 0xF, "hal_iwm HT MCS PLCP drift");

#if defined(ITL_AWDL_NATIVE)
extern bool itlAWDLBuildAllowed();
extern void itlAWDLSetFixedChannel(unsigned ch);
extern void itlAWDLSetChannelClass(unsigned cls);
extern void itlAWDLSetExternalClock(const ItlAWDL::ElectionAdvert *advert, const ItlAWDL::Clock *clock, uint64_t nowUS);
extern int itlAWDLNoteCardStreams(const struct ieee80211com *ic);
extern IOReturn itlAWDLReceiveAction(IOEthernetController *owner, mbuf_t packet, size_t frameLength,
                                     uint32_t channel, int32_t rssi);
extern void itlAWDLObserveData(IOEthernetController *owner, const uint8_t *frame, size_t length);
extern IOReturn itlAWDLBuildSyncProbe(IOEthernetController *owner, mbuf_t *packet, uint64_t nowUS);
extern IOReturn itlAWDLBuildTransmit(IOEthernetController *owner, mbuf_t *packet);
extern unsigned itlAWDLTransmitQueued(IOEthernetController *owner);
extern bool itlAWDLServiceTransmit(IOEthernetController *owner);
extern void itlAWDLNoteExternalData(const uint8_t *peerMac, bool isRx, uint64_t nowUS);
extern void itlAWDLResetExternalData();
extern void itlAWDLNotifyWindow(IOEthernetController *owner, bool start, uint32_t channel,
                                bool width80, uint64_t nowUS);
extern volatile uint32_t itlAWDLSyncOn;
extern volatile uint32_t itlAWDLUmiPending, itlAWDLUmiGo;
extern volatile uint64_t itlAWDLTemplateChangeUS;
extern volatile int itlAWDLForceMI;
extern volatile uint32_t itlAWDLSelfMetric, itlAWDLSelfCounter, itlAWDLSelfKnown;
extern volatile uint32_t itlAWDLSelfElectionId, itlAWDLSelfElectionIdKnown;
extern volatile int32_t itlAWDLElectionRssiFromMacOS;
extern ItlAWDL::MacOSElectionChoice itlAWDLMacChoice;
extern volatile uint32_t itlAWDLMacChoiceVersion;
#endif

// Serialized under _fWorkloop (single ItlIwm adapter): tracks peer election, AW timing,
// adaptive unicast data rate (12..130 Mbps), and 64 TU multicast mDNS repeats for Mac -> iPad discovery.
static ItlAWDL::Election iwmAwdlElection;
static ItlAWDL::PeerSchedule iwmAwdlPeerSched;
static ItlAWDL::DataRateState iwmAwdlDataRate;
static ItlAWDL::MulticastRepeats iwmAwdlMcastRepeats;

static bool iwmAwdlHasPendingMcastRepeat()
{
    for (const auto &f : iwmAwdlMcastRepeats.frames) {
        if (f.left > 0)
            return true;
    }
    return false;
}

static uint8_t iwmAwdlStaChannel(struct iwm_softc *sc)
{
    struct ieee80211com *ic = &sc->sc_ic;
    if (ic->ic_state != IEEE80211_S_RUN || !ic->ic_bss || !ic->ic_bss->ni_chan)
        return 0;
    const u_int ch = ieee80211_chan2ieee(ic, ic->ic_bss->ni_chan);
    return (ch > 0 && ch < 256U) ? static_cast<uint8_t>(ch) : 0;
}

static bool iwmAwdlCanUse80MHz(struct iwm_softc *sc, uint8_t channel, uint8_t *reason)
{
    if (!sc->sc_nvm.sku_cap_11ac_enable) {
        if (reason) *reason = 1;
        return false;
    }
    const uint8_t start = ItlIwmAC8260::awdlVht80BlockStart(channel);
    if (!start || ItlIwmAC8260::awdlVht80CtrlPos(channel) < 0) {
        if (reason) *reason = 2;
        return false;
    }
    if (ItlIwmAC8260::awdlOverlapsSta80MHzBlock(channel, iwmAwdlStaChannel(sc))) {
        if (reason) *reason = 6;
        return false;
    }
    const struct ieee80211com *ic = &sc->sc_ic;
    if (channel >= nitems(ic->ic_channels) || !(ic->ic_channels[channel].ic_flags & IEEE80211_CHAN_VHT80)) {
        if (reason) *reason = 3;
        return false;
    }
    for (unsigned ch = start; ch <= static_cast<unsigned>(start) + 12U; ch += 4U) {
        if (ch >= nitems(ic->ic_channels)) {
            if (reason) *reason = 4;
            return false;
        }
        const struct ieee80211_channel &sub = ic->ic_channels[ch];
        // awdlVht80BlockStart only permits non-radar UNII-1 (36..48) and UNII-3 (149..161).
        // Intel 8000 LAR NVM sets IWM_NVM_CHANNEL_DFS ("DFS candidate") on UNII-3; only require valid freq.
        if (!sub.ic_freq) {
            if (reason) *reason = 4;
            return false;
        }
    }
    if (reason) *reason = 0;
    return true;
}

static uint64_t iwmAwdlNowUS()
{
    uint64_t uptime = 0, ns = 0;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000ULL;
}

static uint8_t iwmAwdlTxQueueId(const struct iwm_softc *sc)
{
    return isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_DQA_SUPPORT) ?
        IWM_DQA_P2P_DEVICE_QUEUE : IWM_AUX_QUEUE;
}

void ItlIwm::
iwm_awdl_init_flags(struct iwm_softc *sc)
{
    if (sc->sc_awdl.flags_read)
        return;
    sc->sc_awdl.flags_read = true;

    int optIn = 0, iwmOff = 0, globalOff = 0;
    const bool hasOptIn = PE_parse_boot_argn("-iwmawdltest", &optIn, sizeof(optIn));
    const bool hasIwmOff = PE_parse_boot_argn("-iwmawdloff", &iwmOff, sizeof(iwmOff));
    const bool hasGlobalOff = PE_parse_boot_argn("-itlawdloff", &globalOff, sizeof(globalOff));

#if defined(ITL_AWDL_NATIVE)
    const bool buildOk = itlAWDLBuildAllowed();
#else
    const bool buildOk = false;
#endif

    sc->sc_awdl.configured_enabled = ItlIwmAC8260::isAwdlCoexEnabled(hasOptIn, hasIwmOff, hasGlobalOff, buildOk);
    sc->sc_awdl.enabled = sc->sc_awdl.configured_enabled;
    sc->sc_awdl.mac_id = IWM_AWDL_MAC_ID;
    sc->sc_awdl.mac_color = 0;
    sc->sc_awdl.phy_id = IWM_AWDL_PHY_ID;

    int reqChan = 0;
    (void)PE_parse_boot_argn("iwmawdlch", &reqChan, sizeof(reqChan));
    sc->sc_awdl.req_channel = (reqChan > 0 && reqChan < 256) ? static_cast<uint8_t>(reqChan) : 0;
    sc->sc_awdl.channel = ItlIwmAC8260::selectAwdlChannel(
        sc->sc_awdl.req_channel,
        sc->sc_nvm.sku_cap_band_52GHz_enable != 0);

    int reqDur = 0;
    if (PE_parse_boot_argn("iwmawdldur", &reqDur, sizeof(reqDur)) && reqDur >= 16 && reqDur <= 100)
        sc->sc_awdl.duration_override_tu = static_cast<uint32_t>(reqDur);
    else
        sc->sc_awdl.duration_override_tu = 0;

    int noHt = 0;
    sc->sc_awdl.ht_disabled = PE_parse_boot_argn("-iwmawdlnoht", &noHt, sizeof(noHt));

    IORegistryEntry::getRegistryRoot()->setProperty(
        "ItlIwmAWDLActive", sc->sc_awdl.enabled ? 1U : 0U, 32);
    if (sc->sc_awdl.enabled)
        iwm_awdl_publish_diag(sc);
}

void ItlIwm::
iwm_awdl_publish_diag(struct iwm_softc *sc)
{
    const struct iwm_awdl_state &a = sc->sc_awdl;
    const uint8_t qid = iwmAwdlTxQueueId(sc);
    const int queued = (qid < nitems(sc->txq)) ? sc->txq[qid].queued : -1;
    char buf[256];
    snprintf(buf, sizeof(buf),
             "%s ch=%u w=%u(%u) mac=%u ls=%u bind=%u sta=%u qt=%u txq=%u addr=%u peer=%u el=%u/%u/%u r=%uM te=%u/%u err=%u rec=%u bp=%u fw=%u rxA=%u rxD=%u rxO=%u tx=%u/%u/%u q=%d",
             a.enabled ? "on" : "off",
             static_cast<unsigned>(a.channel),
             a.phy_width_80 ? 80U : 20U,
             static_cast<unsigned>(a.phy80_reason),
             a.mac_active ? 1U : 0U,
             a.listener_active ? 1U : 0U,
             a.binding_active ? 1U : 0U,
             a.sta_active ? 1U : 0U,
             a.quota_active ? (a.quota_high ? 2U : 1U) : 0U,
             a.txq_active ? 1U : 0U,
             a.addr_applied ? 1U : 0U,
             a.peer_known ? 1U : 0U,
             a.elect_following ? 1U : 0U,
             a.elect_clock_valid ? 1U : 0U,
             iwmAwdlElection.count(iwmAwdlNowUS()),
             ItlIwmAC8260::awdlRateMbpsForStep(iwmAwdlDataRate.step),
             a.te_starts, a.te_ends, a.te_errors, a.total_recoveries, a.sta_bmiss_pauses, a.fw_errors,
             a.rx_action, a.rx_data, a.rx_other,
             a.tx_sent, a.tx_ok, a.tx_fail, queued);
    IORegistryEntry::getRegistryRoot()->setProperty("ItlIwmAWDLState", buf);
}

int ItlIwm::
iwm_awdl_phy_ctxt(struct iwm_softc *sc, struct iwm_phy_ctxt *ctxt,
                  uint8_t channel, uint32_t action, bool width80)
{
    const uint8_t band = channel <= 14 ? IWM_PHY_BAND_24 : IWM_PHY_BAND_5;
    const int ctrl80 = width80 ? ItlIwmAC8260::awdlVht80CtrlPos(channel) : -1;
    const uint8_t width = (ctrl80 >= 0) ? IWM_PHY_VHT_CHANNEL_MODE80 : IWM_PHY_VHT_CHANNEL_MODE20;
    const uint8_t ctrlPos = (ctrl80 >= 0) ? static_cast<uint8_t>(ctrl80) : IWM_PHY_VHT_CTRL_POS_1_BELOW;
    // Match 2x2 MIMO RX chains so PHY #1 can receive 2-stream HT/VHT AWDL Data frames from peers.
    const uint32_t rxChains = iwm_mimo_enabled(sc) ? 2U : 1U;
    const uint32_t rxchain =
        (iwm_fw_valid_rx_ant(sc) << IWM_PHY_RX_CHAIN_VALID_POS) |
        (rxChains << IWM_PHY_RX_CHAIN_CNT_POS) |
        (rxChains << IWM_PHY_RX_CHAIN_MIMO_CNT_POS);
    const uint32_t txchain = iwm_fw_valid_tx_ant(sc);

    if (isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS)) {
        struct iwm_phy_context_cmd_uhb cmd;
        memset(&cmd, 0, sizeof(cmd));
        cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(ctxt->id, ctxt->color));
        cmd.action = htole32(action);
        cmd.apply_time = htole32(0);
        cmd.ci.band = band;
        cmd.ci.channel = htole32(channel);
        cmd.ci.width = width;
        cmd.ci.ctrl_pos = ctrlPos;
        cmd.rxchain_info = htole32(rxchain);
        cmd.txchain_info = htole32(txchain);
        return iwm_send_cmd_pdu(sc, IWM_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
    }

    struct iwm_phy_context_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(ctxt->id, ctxt->color));
    cmd.action = htole32(action);
    cmd.apply_time = htole32(0);
    cmd.ci.band = band;
    cmd.ci.channel = channel;
    cmd.ci.width = width;
    cmd.ci.ctrl_pos = ctrlPos;
    cmd.rxchain_info = htole32(rxchain);
    cmd.txchain_info = htole32(txchain);
    return iwm_send_cmd_pdu(sc, IWM_PHY_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwm::
iwm_awdl_send_mac_ctxt(struct iwm_softc *sc, uint32_t action)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwm_awdl_state &a = sc->sc_awdl;
    struct iwm_mac_ctx_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(a.mac_id, a.mac_color));
    cmd.action = htole32(action);
    cmd.mac_type = htole32(IWM_FW_MAC_TYPE_P2P_DEVICE);
    cmd.tsf_id = htole32(IWM_TSF_ID_B);
    if (!a.listener_active && a.addr_known) {
        IEEE80211_ADDR_COPY(cmd.node_addr, a.awdl_addr);
    } else {
        // Distinct locally administered address when LISTENER MAC #2 holds awdl0's address (matches ItlIwx).
        IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_myaddr);
        cmd.node_addr[0] |= 0x02;
        cmd.node_addr[5] ^= 0xa5;
    }
    IEEE80211_ADDR_COPY(cmd.bssid_addr, ItlIwmAC8260::kAwdlBssid);
    cmd.cck_rates = htole32(a.channel <= 14 ? 0x0f : 0);
    cmd.ofdm_rates = htole32(0x15);
    cmd.filter_flags = htole32(a.listener_active ? 0U :
                               (IWM_MAC_FILTER_IN_CONTROL_AND_MGMT |
                                IWM_MAC_FILTER_ACCEPT_GRP |
                                IWM_MAC_FILTER_IN_PROMISC |
                                IWM_MAC_FILTER_IN_BEACON));
    static const uint8_t acFifo[IWM_AC_NUM] = {
        IWM_TX_FIFO_BK, IWM_TX_FIFO_BE, IWM_TX_FIFO_VI, IWM_TX_FIFO_VO,
    };
    for (int i = 0; i < IWM_AC_NUM; i++) {
        cmd.ac[i].cw_min = htole16(15);
        cmd.ac[i].cw_max = htole16(1023);
        cmd.ac[i].aifsn = 3;
        cmd.ac[i].fifos_mask = (1 << acFifo[i]);
        cmd.ac[i].edca_txop = htole16(0);
    }
    cmd.ac[IWM_AC_VO].fifos_mask |= (1 << IWM_TX_FIFO_MCAST);
    cmd.qos_flags = htole32(IWM_MAC_QOS_FLG_UPDATE_EDCA);
    cmd.p2p_dev.is_disc_extended = htole32(0);

    return iwm_send_cmd_pdu(sc, IWM_MAC_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwm::
iwm_awdl_send_listener_mac(struct iwm_softc *sc, uint32_t action)
{
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwm_awdl_state &a = sc->sc_awdl;
    struct iwm_mac_ctx_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(IWM_AWDL_LISTENER_MAC_ID, 0));
    cmd.action = htole32(action);
    if (action != IWM_FW_CTXT_ACTION_REMOVE) {
        // IWM_FW_MAC_TYPE_LISTENER shares PHY #1's binding with P2P_DEVICE so firmware passes
        // 802.11 Data frames (not just Management/Action) during P2P listen Time Events (mirrors ItlIwx).
        cmd.mac_type = htole32(IWM_FW_MAC_TYPE_LISTENER);
        cmd.tsf_id = htole32(IWM_TSF_ID_B);
        if (a.addr_known) {
            IEEE80211_ADDR_COPY(cmd.node_addr, a.awdl_addr);
        } else {
            IEEE80211_ADDR_COPY(cmd.node_addr, ic->ic_myaddr);
            cmd.node_addr[0] |= 0x02;
            cmd.node_addr[5] ^= 0x5a;
        }
        IEEE80211_ADDR_COPY(cmd.bssid_addr, ItlIwmAC8260::kAwdlBssid);
        cmd.cck_rates = htole32(a.channel <= 14 ? 0x0f : 0);
        cmd.ofdm_rates = htole32(0x15);
        cmd.filter_flags = htole32(IWM_MAC_FILTER_IN_PROMISC |
                                   IWM_MAC_FILTER_IN_CONTROL_AND_MGMT |
                                   IWM_MAC_FILTER_ACCEPT_GRP);
    }
    return iwm_send_cmd_pdu(sc, IWM_MAC_CONTEXT_CMD, 0, sizeof(cmd), &cmd);
}

int ItlIwm::
iwm_awdl_setup_context(struct iwm_softc *sc, uint8_t channel)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    int err;

    if (!a.enabled || sc->sc_fw_err || (sc->sc_flags & (IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL)))
        return ENXIO;

    channel = ItlIwmAC8260::selectAwdlChannel(channel, sc->sc_nvm.sku_cap_band_52GHz_enable != 0);
    a.channel = channel;

    struct iwm_phy_ctxt *phy = &sc->sc_phyctxt[a.phy_id];
    phy->id = a.phy_id;
    uint8_t reason = 0;
    bool use80 = iwmAwdlCanUse80MHz(sc, channel, &reason);
    err = iwm_awdl_phy_ctxt(sc, phy, channel, IWM_FW_CTXT_ACTION_MODIFY, use80);
    if (err && use80) {
        use80 = false;
        reason = 5;
        err = iwm_awdl_phy_ctxt(sc, phy, channel, IWM_FW_CTXT_ACTION_MODIFY, false);
    }
    if (err) {
        XYLog("%s: AWDL phy ctxt modify ch=%u failed (%d)\n", DEVNAME(sc), channel, err);
        return err;
    }
    a.phy_width_80 = use80;
    a.phy80_reason = reason;
#if defined(ITL_AWDL_NATIVE)
    itlAWDLSetFixedChannel(a.channel);
    itlAWDLSetChannelClass(a.phy_width_80 ? 128U : 0U);
    (void)itlAWDLNoteCardStreams(&sc->sc_ic);
#endif

    if (!a.listener_active) {
        if (iwm_awdl_send_listener_mac(sc, IWM_FW_CTXT_ACTION_ADD) == 0)
            a.listener_active = true;
    }

    if (!a.mac_active) {
        err = iwm_awdl_send_mac_ctxt(sc, IWM_FW_CTXT_ACTION_ADD);
        if (err) {
            XYLog("%s: AWDL P2P_DEV MAC add failed (%d)\n", DEVNAME(sc), err);
            return err;
        }
        a.mac_active = true;
        a.addr_applied = a.addr_known;
    }

    if (!a.binding_active) {
        auto sendBind = [&](bool includeListener, uint32_t *statusOut) {
            struct iwm_binding_cmd bcmd;
            memset(&bcmd, 0, sizeof(bcmd));
            bcmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
            bcmd.action = htole32(IWM_FW_CTXT_ACTION_ADD);
            bcmd.phy = htole32(IWM_FW_CMD_ID_AND_COLOR(phy->id, phy->color));
            int idx = 0;
            // Put LISTENER first in binding (mirrors ItlIwx) so firmware prioritizes LISTENER on PHY #1.
            if (includeListener && idx < IWM_MAX_MACS_IN_BINDING)
                bcmd.macs[idx++] = htole32(IWM_FW_CMD_ID_AND_COLOR(IWM_AWDL_LISTENER_MAC_ID, 0));
            if (idx < IWM_MAX_MACS_IN_BINDING)
                bcmd.macs[idx++] = htole32(IWM_FW_CMD_ID_AND_COLOR(a.mac_id, a.mac_color));
            for (; idx < IWM_MAX_MACS_IN_BINDING; idx++)
                bcmd.macs[idx] = htole32(IWM_FW_CTXT_INVALID);
            if (channel <= 14 || !isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_CDB_SUPPORT))
                bcmd.lmac_id = htole32(IWM_LMAC_24G_INDEX);
            else
                bcmd.lmac_id = htole32(IWM_LMAC_5G_INDEX);

            const size_t blen = isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT) ?
                sizeof(bcmd) : sizeof(struct iwm_binding_cmd_v1);
            return iwm_send_cmd_pdu_status(sc, IWM_BINDING_CONTEXT_CMD, blen, &bcmd, statusOut);
        };

        uint32_t status = 0;
        err = sendBind(a.listener_active, &status);
        if ((err || status != 0) && a.listener_active) {
            // Fall back cleanly to single P2P_DEVICE MAC if firmware refuses shared LISTENER binding.
            (void)iwm_awdl_send_listener_mac(sc, IWM_FW_CTXT_ACTION_REMOVE);
            a.listener_active = false;
            (void)iwm_awdl_send_mac_ctxt(sc, IWM_FW_CTXT_ACTION_MODIFY);
            status = 0;
            err = sendBind(false, &status);
        }
        if (err || status != 0) {
            XYLog("%s: AWDL binding add failed (err=%d status=%u)\n", DEVNAME(sc), err, status);
            return err ? err : EIO;
        }
        a.binding_active = true;
    }

    const uint8_t qid = iwmAwdlTxQueueId(sc);
    if (!a.txq_active) {
        if (!iwm_nic_lock(sc)) {
            XYLog("%s: AWDL nic lock failed before txq %u\n", DEVNAME(sc), qid);
            return EIO;
        }
        // Match P2P_DEVICE MAC AC_BE FIFO so firmware drains TXQ #2 during listen Time Events.
        const int fifo = iwm_ac_to_tx_fifo[EDCA_AC_BE];
        if (isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_DQA_SUPPORT))
            err = iwm_enable_txq(sc, IWM_AWDL_STA_ID, qid, fifo, 0, IWM_MAX_TID_COUNT, 0);
        else
            err = iwm_enable_ac_txq(sc, qid, fifo);
        iwm_nic_unlock(sc);
        if (err) {
            XYLog("%s: AWDL enable txq %u failed (%d)\n", DEVNAME(sc), qid, err);
            return err;
        }
        a.txq_active = true;
    }

    if (!a.sta_active) {
        auto sendAddSta = [&](uint32_t macId, uint32_t macColor, bool mimo2, uint32_t *statusOut) {
            struct iwm_add_sta_cmd scmd;
            memset(&scmd, 0, sizeof(scmd));
            scmd.sta_id = IWM_AWDL_STA_ID;
            if (isset(sc->sc_ucode_api, IWM_UCODE_TLV_API_STA_TYPE))
                scmd.station_type = IWM_STA_GENERAL_PURPOSE;
            scmd.mac_id_n_color = htole32(IWM_FW_CMD_ID_AND_COLOR(macId, macColor));
            IEEE80211_ADDR_COPY(scmd.addr, etherbroadcastaddr);
            scmd.tfd_queue_msk = htole32(1U << qid);
            scmd.tid_disable_tx = htole16(0xffff);
            scmd.station_flags = htole32(IWM_STA_FLG_FAT_EN_20MHZ |
                                         (mimo2 ? IWM_STA_FLG_MIMO_EN_MIMO2 : IWM_STA_FLG_MIMO_EN_SISO));
            scmd.station_flags_msk = htole32(IWM_STA_FLG_FAT_EN_MSK | IWM_STA_FLG_MIMO_EN_MSK);

            const size_t slen = isset(sc->sc_ucode_api, IWM_UCODE_TLV_API_STA_TYPE) ?
                sizeof(scmd) : sizeof(struct iwm_add_sta_cmd_v7);
            return iwm_send_cmd_pdu_status(sc, IWM_ADD_STA, slen, &scmd, statusOut);
        };

        // iwm-8000C-36 firmware accepts ADD_STA on LISTENER (MAC #2) but never drains TXQ #2 from it
        // (tx=16/0/0 q=16); keep IWM_AWDL_STA_ID on P2P_DEVICE (MAC #1) for TX while LISTENER (MAC #2)
        // runs 50/50 TIME_QUOTA on PHY #1 for continuous RX (rxA=299, err=0).
        bool wantMimo2 = !a.ht_disabled && iwm_mimo_enabled(sc) && ((iwm_fw_valid_tx_ant(sc) & 0x3U) == 0x3U);
        uint32_t status = IWM_ADD_STA_SUCCESS;
        err = sendAddSta(a.mac_id, a.mac_color, wantMimo2, &status);
        if ((err || (status & IWM_ADD_STA_STATUS_MASK) != IWM_ADD_STA_SUCCESS) && wantMimo2) {
            wantMimo2 = false;
            status = IWM_ADD_STA_SUCCESS;
            err = sendAddSta(a.mac_id, a.mac_color, false, &status);
        }
        if (err || (status & IWM_ADD_STA_STATUS_MASK) != IWM_ADD_STA_SUCCESS) {
            XYLog("%s: AWDL add_sta failed (err=%d status=0x%x)\n", DEVNAME(sc), err, status);
            return err ? err : EIO;
        }
        a.sta_mimo2 = wantMimo2;
        a.sta_active = true;
        // Stay strictly within 20 MHz (HT20 2x2 SGI max 144M) to match FAT_EN_20MHZ on GENERAL_PURPOSE STA.
        iwmAwdlDataRate.top = a.ht_disabled ? ItlAWDL::kLegacyRateTop : (a.sta_mimo2 ? 9U : 4U);
        iwmAwdlDataRate.failedStep = iwmAwdlDataRate.top + 1U;
    }

    return 0;
}

void ItlIwm::
iwm_awdl_sync_quota(struct iwm_softc *sc, bool want, bool high)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (isset(sc->sc_enabled_capa, IWM_UCODE_TLV_CAPA_DYNAMIC_QUOTA)) {
        a.quota_wanted = want && a.binding_active && a.listener_active;
        a.quota_active = a.quota_wanted;
        a.quota_high = a.quota_active && high;
        return;
    }
    struct ieee80211com *ic = &sc->sc_ic;
    auto isStaReady = [&]() -> struct iwm_node * {
        struct iwm_node *node = reinterpret_cast<struct iwm_node *>(ic->ic_bss);
        if (ic->ic_state != IEEE80211_S_RUN || !node || !node->in_phyctxt ||
            !(sc->sc_flags & IWM_FLAG_BINDING_ACTIVE) || sc->sc_fw_err ||
            (sc->sc_flags & (IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL)))
            return nullptr;
        return node;
    };
    struct iwm_node *in = isStaReady();
    const int gen = sc->sc_generation;
    if (want) {
        if (!in || !a.binding_active || !a.listener_active || a.quota_failed ||
            (a.quota_active && a.quota_high == high))
            return;
        a.quota_wanted = true;
        a.quota_high = high;
        const int err = iwm_update_quotas(sc, in, 1);
        if (gen != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
            return;
        if (err == 0) {
            a.quota_active = true;
        } else {
            a.quota_failed = true;
            a.quota_wanted = false;
            a.quota_active = false;
            a.quota_high = false;
            if (struct iwm_node *cur = isStaReady())
                (void)iwm_update_quotas(sc, cur, 1);
        }
    } else if (a.quota_wanted || a.quota_active) {
        a.quota_wanted = false;
        a.quota_active = false;
        a.quota_high = false;
        if (in)
            (void)iwm_update_quotas(sc, in, 1);
    }
}

void ItlIwm::
iwm_awdl_pause_for_sta(struct iwm_softc *sc, uint64_t durationUS)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || !durationUS)
        return;
    const uint64_t until = iwmAwdlNowUS() + durationUS;
    if (until > a.sta_pause_until_us)
        a.sta_pause_until_us = until;
    if (a.te_active)
        iwm_awdl_stop_listen_te(sc);
    if (a.quota_active && sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN))
        timeout_add_msec(&sc->sc_awdl_to, 2);
}

void ItlIwm::
iwm_awdl_note_sta_bmiss(struct iwm_softc *sc, uint32_t missed)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled)
        return;
    const uint32_t thres = sc->sc_ic.ic_bmissthres > 0 ? static_cast<uint32_t>(sc->sc_ic.ic_bmissthres) : 7U;
    const uint64_t pauseUS = ItlIwmAC8260::awdlBmissPauseUS(missed, thres);
    if (!pauseUS)
        return;
    ++a.sta_bmiss_pauses;
    iwm_awdl_pause_for_sta(sc, pauseUS);
}

void ItlIwm::
iwm_awdl_stop_listen_te(struct iwm_softc *sc)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.te_active)
        return;

    struct iwm_time_event_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.action = htole32(IWM_FW_CTXT_ACTION_REMOVE);
    cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(a.mac_id, a.mac_color));
    cmd.id = htole32(a.te_uid);

    struct iwm_host_cmd hcmd = {
        .id = IWM_TIME_EVENT_CMD,
        .flags = IWM_CMD_ASYNC,
    };
    hcmd.data[0] = &cmd;
    hcmd.len[0] = sizeof(cmd);
    (void)iwm_send_cmd(sc, &hcmd);

    a.te_active = false;
    a.te_uid = 0;
    a.te_started_us = 0;
    a.early_te_uid = 0;
    a.early_te_action = 0;
    a.early_te_status = 1U;
    a.last_te_end_us = iwmAwdlNowUS();
}

void ItlIwm::
iwm_awdl_teardown_context(struct iwm_softc *sc)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (sc->sc_awdl_to)
        timeout_del(&sc->sc_awdl_to);

    if (!sc->sc_fw_err && !(sc->sc_flags & (IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL))) {
        iwm_awdl_stop_listen_te(sc);
        iwm_awdl_sync_quota(sc, false);
#if defined(ITL_AWDL_NATIVE)
        (void)itlAWDLServiceTransmit(getController());
#endif
    }

    a.te_active = false;
    a.te_pending = false;
    a.reply_kick_pending = false;
    a.want_awdl_prev = false;
    a.te_uid = 0;
    a.early_te_uid = 0;
    a.early_te_action = 0;
    a.early_te_status = 1U;
    a.te_started_us = 0;
    a.last_te_end_us = 0;
    a.last_data_us = 0;
    a.last_tx_req_us = 0;
    a.bulk_window_us = 0;
    a.last_bulk_us = 0;
    a.bulk_frames = 0;
    a.last_tpl_us = 0;
    a.sta_active = false;
    a.sta_mimo2 = false;
    a.quota_wanted = false;
    a.quota_active = false;
    a.quota_high = false;
    a.quota_failed = false;
    a.sta_pause_until_us = 0;
    a.txq_active = false;
    a.binding_active = false;
    a.listener_active = false;
    a.mac_active = false;
    a.addr_applied = false;
    memset(a.tx_is_udata, 0, sizeof(a.tx_is_udata));
}

int ItlIwm::
iwm_awdl_start_listen_te(struct iwm_softc *sc, uint32_t duration_tu)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.mac_active || !a.binding_active || a.te_active || a.te_pending)
        return EBUSY;

    struct iwm_time_event_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.action = htole32(IWM_FW_CTXT_ACTION_ADD);
    cmd.id_and_color = htole32(IWM_FW_CMD_ID_AND_COLOR(a.mac_id, a.mac_color));
    cmd.id = htole32(IWM_TE_P2P_DEVICE_LISTEN);
    cmd.apply_time = htole32(0);
    cmd.max_frags = IWM_TE_V2_FRAG_NONE;
    cmd.max_delay = htole32(500);
    cmd.interval = htole32(1);
    cmd.duration = htole32(duration_tu);
    cmd.repeat = 1;
    cmd.policy = htole16(IWM_TE_V2_NOTIF_HOST_EVENT_START |
                         IWM_TE_V2_NOTIF_HOST_EVENT_END |
                         IWM_T2_V2_START_IMMEDIATELY);

    struct iwm_rx_packet *pkt = NULL;
    struct iwm_time_event_resp *resp = NULL;
    struct iwm_host_cmd hcmd = {
        .id = IWM_TIME_EVENT_CMD,
        .flags = IWM_CMD_WANT_RESP,
        .resp_pkt_len = sizeof(*pkt) + sizeof(*resp),
    };
    hcmd.data[0] = &cmd;
    hcmd.len[0] = sizeof(cmd);

    const int gen = sc->sc_generation;
    a.early_te_uid = 0;
    a.early_te_action = 0;
    a.early_te_status = 1U;
    a.te_pending = true;
    int err = iwm_send_cmd(sc, &hcmd);
    a.te_pending = false;
    if (err) {
        a.early_te_uid = 0;
        a.early_te_action = 0;
        a.early_te_status = 1U;
        ++a.te_errors;
        return err;
    }
    if (gen != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN)) {
        a.early_te_uid = 0;
        a.early_te_action = 0;
        a.early_te_status = 1U;
        iwm_free_resp(sc, &hcmd);
        return ECANCELED;
    }

    uint32_t startedUid = 0;
    uint32_t earlyAction = 0;
    uint32_t earlyStatus = 1U;
    pkt = hcmd.resp_pkt;
    if (!pkt || (pkt->hdr.flags & IWM_CMD_FAILED_MSK) ||
        iwm_rx_packet_payload_len(pkt) != sizeof(*resp)) {
        err = EIO;
    } else {
        resp = (struct iwm_time_event_resp *)pkt->data;
        if (le32toh(resp->status) == 0) {
            startedUid = le32toh(resp->unique_id);
            if (a.early_te_uid == startedUid) {
                earlyAction = a.early_te_action;
                earlyStatus = a.early_te_status;
            }
            a.te_uid = startedUid;
            a.te_active = true;
            a.te_started_us = iwmAwdlNowUS();
        } else {
            err = EIO;
        }
    }
    a.early_te_uid = 0;
    a.early_te_action = 0;
    a.early_te_status = 1U;
    iwm_free_resp(sc, &hcmd);
    if (err)
        ++a.te_errors;
    else if (earlyAction)
        iwm_awdl_time_event_notif(sc, startedUid, earlyAction, earlyStatus);
    return err;
}

int ItlIwm::
iwm_awdl_tx_frame(struct iwm_softc *sc, mbuf_t m, uint8_t channel, bool useDataRate)
{
    if (!m)
        return EINVAL;
#ifdef AIRPORT_VTD
    if (dmaDetaching) {
        mbuf_freem(m);
        return ENXIO;
    }
#endif
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || !a.sta_active || !a.txq_active || sc->sc_fw_err ||
        (sc->sc_flags & (IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL))) {
        mbuf_freem(m);
        return ENXIO;
    }

    const uint8_t qid = iwmAwdlTxQueueId(sc);
    if (qid >= nitems(sc->txq)) {
        mbuf_freem(m);
        return ENXIO;
    }
    struct iwm_tx_ring *ring = &sc->txq[qid];
    if (!ring->desc || ring->data[ring->cur].m || ring->queued >= 48) {
        mbuf_freem(m);
        return ENOBUFS;
    }

    const int totlen = static_cast<int>(mbuf_pkthdr_len(m));
    if (totlen < static_cast<int>(sizeof(struct ieee80211_frame)) ||
        !mbuf_data(m) || mbuf_len(m) < sizeof(struct ieee80211_frame)) {
        mbuf_freem(m);
        return EINVAL;
    }

    struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
    const u_int hdrlen = ieee80211_get_hdrlen(wh);
    if (hdrlen < sizeof(struct ieee80211_frame) || hdrlen > static_cast<u_int>(totlen)) {
        mbuf_freem(m);
        return EINVAL;
    }

    struct iwm_tfd *desc = &ring->desc[ring->cur];
    memset(desc, 0, sizeof(*desc));
    struct iwm_tx_data *data = &ring->data[ring->cur];
    struct iwm_device_cmd *cmd = &ring->cmd[ring->cur];
    cmd->hdr.code = IWM_TX_CMD;
    cmd->hdr.flags = 0;
    cmd->hdr.qid = ring->qid;
    cmd->hdr.idx = ring->cur;

    struct iwm_tx_cmd *tx = (struct iwm_tx_cmd *)cmd->data;
    memset(tx, 0, sizeof(*tx));

    const bool isUnicastData =
        ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA) &&
        !IEEE80211_IS_MULTICAST(wh->i_addr1);
    const bool trackDataRate = isUnicastData && useDataRate;
    const uint8_t tx_ant = iwm_fw_valid_tx_ant(sc);
    uint32_t rate_n_flags = 0;
    if (trackDataRate) {
        rate_n_flags = ItlIwmAC8260::awdlRateNFlagsForStep(
            iwmAwdlDataRate.step, tx_ant, !a.ht_disabled, a.sta_mimo2);
    } else {
        uint32_t ant_bit = 1U;
        if (tx_ant & 1U)
            ant_bit = 1U;
        else if (tx_ant & 2U)
            ant_bit = 2U;
        else if (tx_ant & 4U)
            ant_bit = 4U;
        // Action/Sync, multicast & mDNS unicast copies stay at 6 Mbps OFDM for maximum discovery range.
        rate_n_flags = IWL_RATE_6M_PLCP | (ant_bit << RATE_MCS_ANT_POS);
    }
    tx->rate_n_flags = htole32(rate_n_flags);
    tx->sta_id = IWM_AWDL_STA_ID;
    tx->rts_retry_limit = IWM_RTS_DFAULT_RETRY_LIMIT;
    tx->data_retry_limit = isUnicastData ? IWM_DEFAULT_TX_RETRY : IWM_MGMT_DFAULT_RETRY_LIMIT;
    tx->pm_frame_timeout = htole16(0);
    tx->driver_txop = 0;
    tx->len = htole16(totlen);
    tx->tid_tspec = IWM_MAX_TID_COUNT;
    tx->life_time = htole32(IWM_TX_CMD_LIFE_TIME_INFINITE);
    tx->sec_ctl = 0;
    tx->dram_lsb_ptr = htole32(data->scratch_paddr);
    tx->dram_msb_ptr = iwm_get_dma_hi_addr(data->scratch_paddr);

    uint32_t flags = IWM_TX_CMD_FLG_SEQ_CTL | IWM_TX_CMD_FLG_BT_DIS;
    if (!IEEE80211_IS_MULTICAST(wh->i_addr1))
        flags |= IWM_TX_CMD_FLG_ACK;

    static const int kTb0Size = 20;
    const uint16_t rawLen = sizeof(struct iwm_tx_cmd) + sizeof(struct iwm_cmd_header) + hdrlen - kTb0Size;
    const uint16_t tb1Len = _ALIGN(rawLen, 4);
    if (tb1Len != rawLen) {
        flags |= IWM_TX_CMD_FLG_MH_PAD;
        tx->offload_assist |= htole16(IWM_TX_CMD_OFFLD_PAD);
    }
    tx->tx_flags = htole32(flags);

    uint16_t frameFc = 0;
    memcpy(&frameFc, &wh->i_fc[0], sizeof(frameFc));
    memcpy(reinterpret_cast<uint8_t *>(tx) + sizeof(*tx), wh, hdrlen);
    mbuf_adj(m, hdrlen);

    IOPhysicalSegment segs[IWM_NUM_OF_TBS - 2];
    int nsegs = 0;
    if (mbuf_pkthdr_len(m) > 0) {
        if (!data->map) {
            mbuf_freem(m);
            return ENOMEM;
        }
        nsegs = bus_dmamap_packet(data->map, m, &segs[0], IWM_NUM_OF_TBS - 2, false);
        if (nsegs == 0) {
            mbuf_freem(m);
            return ENOMEM;
        }
    }

    data->m = m;
    data->in = NULL;
    data->totlen = totlen;
    data->fc = frameFc;
    data->info.band = channel <= 14 ? NL80211_BAND_2GHZ : NL80211_BAND_5GHZ;

    desc->num_tbs = 2 + nsegs;
    desc->tbs[0].lo = htole32(data->cmd_paddr);
    desc->tbs[0].hi_n_len = htole16(iwm_get_dma_hi_addr(data->cmd_paddr) | (kTb0Size << 4));
    desc->tbs[1].lo = htole32(data->cmd_paddr + kTb0Size);
    desc->tbs[1].hi_n_len = htole16(iwm_get_dma_hi_addr(data->cmd_paddr + kTb0Size) | (tb1Len << 4));
    for (int i = 0; i < nsegs; i++) {
        desc->tbs[i + 2].lo = htole32(segs[i].location);
        desc->tbs[i + 2].hi_n_len = htole16(iwm_get_dma_hi_addr(segs[i].location) | (segs[i].length << 4));
    }

    a.tx_is_udata[ring->cur] = trackDataRate ? 1U : 0U;
    iwm_update_sched(sc, ring->qid, ring->cur, IWM_AWDL_STA_ID, le16toh(tx->len));
    ring->cur = (ring->cur + 1) % IWM_TX_RING_COUNT;
    IWM_WRITE(sc, IWM_HBUS_TARG_WRPTR, ring->qid << 8 | ring->cur);
    ++ring->queued;
    ++a.tx_sent;
    if (trackDataRate) {
        const uint64_t txNowUS = iwmAwdlNowUS();
        a.last_data_us = txNowUS;
        ItlIwmAC8260::noteAwdlBulkFrame(a.bulk_window_us, a.bulk_frames, a.last_bulk_us, txNowUS);
    }
    return 0;
}

void ItlIwm::
iwm_awdl_tx_complete(struct iwm_softc *sc, bool acked, int ringIdx, bool statusKnown)
{
    if (acked)
        ++sc->sc_awdl.tx_ok;
    else
        ++sc->sc_awdl.tx_fail;
    if (ringIdx >= 0 && ringIdx < IWM_TX_RING_COUNT && sc->sc_awdl.tx_is_udata[ringIdx]) {
        sc->sc_awdl.tx_is_udata[ringIdx] = 0;
        if (statusKnown)
            ItlAWDL::noteDataResult(iwmAwdlDataRate, acked);
    }
}

void ItlIwm::
iwm_awdl_on_tx_done(struct iwm_softc *sc)
{
#if defined(ITL_AWDL_NATIVE)
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || !a.te_active || sc->sc_fw_err ||
        (sc->sc_flags & (IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL)))
        return;
    const uint8_t qid = iwmAwdlTxQueueId(sc);
    if (qid < nitems(sc->txq) && sc->txq[qid].queued < 24 &&
        (itlAWDLTransmitQueued(getController()) > 0 || iwmAwdlMcastRepeats.due(iwmAwdlNowUS()) != nullptr))
        iwm_awdl_drain_tx(sc, iwmAwdlNowUS(), false);
#else
    (void)sc;
#endif
}

void ItlIwm::
iwm_awdl_update_election(struct iwm_softc *sc, uint64_t nowUS)
{
#if defined(ITL_AWDL_NATIVE)
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.addr_known)
        return;

    ItlAWDL::ElectionResult r {};
    bool resolved = false;
    {
        ItlAWDL::MacOSElectionChoice choice {};
        const uint32_t v = itlAWDLMacChoiceVersion;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        memcpy(&choice, &itlAWDLMacChoice, sizeof(choice));
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (v && !(v & 1U) && v == itlAWDLMacChoiceVersion) {
            r = iwmAwdlElection.runMacOS(a.awdl_addr, choice, nowUS, &resolved,
                                         itlAWDLSelfKnown ? itlAWDLSelfCounter : 1U);
        }
    }
    if (!resolved) {
        ItlAWDL::AppleElectionInputs in {};
        in.selfMetric = itlAWDLSelfKnown ? itlAWDLSelfMetric : 60U;
        in.selfCounter = itlAWDLSelfKnown ? itlAWDLSelfCounter : 1U;
        in.minRssi5Dbm = itlAWDLElectionRssiFromMacOS ? int32_t(itlAWDLElectionRssiFromMacOS) : -78;
        in.hostEdgeDbm = -58;
        in.haveElectionId = itlAWDLSelfElectionIdKnown != 0;
        in.electionId = itlAWDLSelfElectionId;
        r = iwmAwdlElection.runApple(a.awdl_addr, in, nowUS);
    }

    ItlAWDL::ElectionAdvert advert {};
    memcpy(advert.master, r.master, 6);
    memcpy(advert.sync, r.sync, 6);
    advert.height = r.height;
    advert.masterMetric = r.masterMetric;
    advert.masterCounter = r.masterCounter;
    const ItlAWDL::Clock clk = r.clockValid ? r.clock : ItlAWDL::ownClock();
    itlAWDLSetExternalClock(&advert, &clk, nowUS);
    a.elect_following = r.following;
    a.elect_clock_valid = r.clockValid;
#else
    (void)sc;
    (void)nowUS;
#endif
}

void ItlIwm::
iwm_awdl_drain_tx(struct iwm_softc *sc, uint64_t nowUS, bool sendSync)
{
#if defined(ITL_AWDL_NATIVE)
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || !a.te_active || !a.sta_active || !a.txq_active || !itlAWDLSyncOn)
        return;

    // Always complete previously accepted awdl0 Skywalk TX packets so the TX ring never stalls.
    (void)itlAWDLServiceTransmit(getController());
    iwm_awdl_update_election(sc, nowUS);

    const uint64_t tplUS = itlAWDLTemplateChangeUS;
    const bool umiPending = itlAWDLUmiPending != 0;
    const bool miDue = tplUS != 0 && tplUS > a.last_tpl_us;
    const uint64_t minSyncGapUS = (umiPending || miDue) ? 2000ULL : 14000ULL;
    if ((sendSync || umiPending || miDue) &&
        (!a.last_sync_tx_us || nowUS < a.last_sync_tx_us || (nowUS - a.last_sync_tx_us) >= minSyncGapUS)) {
        mbuf_t syncPkt = NULL;
        itlAWDLUmiGo = umiPending ? 1U : 0U;
        itlAWDLForceMI = (!umiPending && miDue) ? 1 : 0;
        itlAWDLSetFixedChannel(a.channel);
        itlAWDLSetChannelClass(a.phy_width_80 ? 128U : 0U);
        const IOReturn built = itlAWDLBuildSyncProbe(getController(), &syncPkt, nowUS);
        itlAWDLUmiGo = 0;
        itlAWDLForceMI = 0;
        if (built == kIOReturnSuccess && syncPkt) {
            const size_t syncLen = mbuf_len(syncPkt);
            uint8_t *syncBytes = (!mbuf_next(syncPkt) && syncLen >= 16) ?
                mtod(syncPkt, uint8_t *) : nullptr;
            if (!syncBytes) {
                mbuf_freem(syncPkt);
            } else {
                const uint8_t *sa = syncBytes + 10;
                if (!a.addr_known || !ItlIwmAC8260::sameMac(a.awdl_addr, sa)) {
                    IEEE80211_ADDR_COPY(a.awdl_addr, sa);
                    a.addr_known = true;
                    a.addr_applied = false;
                }
                // Stamp live TX channel & hand-off PHY clock right before sending (mirrors ItlIwx).
                (void)ItlAWDL::setSyncFrameChannel(syncBytes, syncLen, a.channel);
                (void)ItlAWDL::setSyncFramePhyTime(syncBytes, syncLen, static_cast<uint32_t>(iwmAwdlNowUS()));
                // iwm_awdl_tx_frame takes ownership of syncPkt and frees it on error.
                if (iwm_awdl_tx_frame(sc, syncPkt, a.channel, false) == 0) {
                    a.last_sync_tx_us = nowUS;
                    if (miDue && !umiPending)
                        a.last_tpl_us = tplUS;
                }
            }
        }
    }

    const uint8_t qid = iwmAwdlTxQueueId(sc);
    // Widen unicast mDNS copy eligibility to peers heard in the last 10 s so Mac -> iPad discovery
    // queries also get hardware-ACKed unicast delivery in addition to repeated multicast copies.
    const bool peerRecent = a.peer_known &&
        ((nowUS >= a.last_peer_us && (nowUS - a.last_peer_us) < 10000000ULL) ||
         (iwmAwdlPeerSched.timingUsable(nowUS, true) && iwmAwdlPeerSched.channelAt(nowUS) == a.channel));

    auto sendFrameCopy = [&](const uint8_t *raw, size_t copyLen, const uint8_t *unicastOverride) -> bool {
        if (!raw || copyLen < 24 || copyLen > 2048 || qid >= nitems(sc->txq) || sc->txq[qid].queued >= 47)
            return false;
        mbuf_t copy = getController()->allocatePacket(static_cast<uint32_t>(copyLen));
        if (!copy || mbuf_next(copy) || !mbuf_data(copy) || mbuf_maxlen(copy) < copyLen) {
            if (copy)
                mbuf_freem(copy);
            return false;
        }
        uint8_t *dst = mtod(copy, uint8_t *);
        memcpy(dst, raw, copyLen);
        if (unicastOverride)
            IEEE80211_ADDR_COPY(dst + 4, unicastOverride);
        mbuf_setlen(copy, copyLen);
        mbuf_pkthdr_setlen(copy, copyLen);
        return iwm_awdl_tx_frame(sc, copy, a.channel, false) == 0;
    };

    // Drain due 64 TU multicast mDNS repeats first so Mac -> iPad discovery hits iPad's AWDL slot.
    for (int rep = 0; rep < 4 && qid < nitems(sc->txq) && sc->txq[qid].queued < 46; ++rep) {
        ItlAWDL::MulticastRepeat *due = iwmAwdlMcastRepeats.due(nowUS);
        if (!due)
            break;
        if (peerRecent && sendFrameCopy(due->bytes, due->length, a.last_peer_addr))
            itlAWDLNoteExternalData(a.last_peer_addr, false, nowUS);
        if (!sendFrameCopy(due->bytes, due->length, nullptr))
            break;
        ItlAWDL::MulticastRepeats::sent(*due, nowUS);
    }

    for (int burst = 0; burst < 24 && qid < nitems(sc->txq) && sc->txq[qid].queued < 47; ++burst) {
        mbuf_t dataPkt = NULL;
        if (itlAWDLBuildTransmit(getController(), &dataPkt) != kIOReturnSuccess || !dataPkt)
            break;
        a.last_tx_req_us = nowUS;
        uint8_t destMac[6] = {};
        const bool contigData = !mbuf_next(dataPkt) && mbuf_data(dataPkt);
        const bool haveDest = contigData && mbuf_len(dataPkt) >= 10;
        if (haveDest)
            memcpy(destMac, mtod(dataPkt, const uint8_t *) + 4, 6);
        if (contigData && mbuf_len(dataPkt) >= 24 && mbuf_len(dataPkt) <= 2048) {
            const uint8_t *raw = mtod(dataPkt, const uint8_t *);
            const size_t copyLen = mbuf_len(dataPkt);
            if (IEEE80211_IS_MULTICAST(raw + 4)) {
                if (peerRecent) {
                    iwmAwdlMcastRepeats.add(raw, copyLen, nowUS, 4U);
                    if (sendFrameCopy(raw, copyLen, a.last_peer_addr))
                        itlAWDLNoteExternalData(a.last_peer_addr, false, nowUS);
                }
            }
        }
        if (iwm_awdl_tx_frame(sc, dataPkt, a.channel) != 0)
            break;
        itlAWDLNoteExternalData(haveDest ? destMac : nullptr, false, nowUS);
    }
    (void)itlAWDLServiceTransmit(getController());
#else
    (void)sc;
    (void)nowUS;
    (void)sendSync;
#endif
}

void ItlIwm::
iwm_awdl_kick_reply_te(struct iwm_softc *sc, uint64_t nowUS, bool isData)
{
#if defined(ITL_AWDL_NATIVE)
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || !itlAWDLSyncOn || !sc->sc_awdl_to ||
        a.consec_errors > 0 || (a.recover_until_us && nowUS < a.recover_until_us) ||
        (a.sta_pause_until_us && nowUS < a.sta_pause_until_us))
        return;
    struct ieee80211com *ic = &sc->sc_ic;
    ItlIwmAC8260::ReplyTeKickInput in {};
    in.fromPeer = true;
    in.teActive = a.te_active;
    in.tePending = a.te_pending;
    in.kickPending = a.reply_kick_pending;
    in.macActive = a.mac_active;
    in.bindingActive = a.binding_active;
    in.radioBusy = sc->sc_fw_err || ic->ic_mgt_timer != 0 ||
        (sc->sc_flags & (IWM_FLAG_SCANNING | IWM_FLAG_BGSCAN | IWM_FLAG_TE_ACTIVE |
                         IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL)) != 0 ||
        ic->ic_state == IEEE80211_S_AUTH || ic->ic_state == IEEE80211_S_ASSOC;
    in.hasQueuedTx = itlAWDLTransmitQueued(getController()) > 0;
    in.nowUS = nowUS;
    in.lastTeEndUS = a.last_te_end_us;
    in.lastSyncTxUS = a.last_sync_tx_us;
    in.staAssociated = (ic->ic_state == IEEE80211_S_RUN);
    in.urgentSync = isData || (itlAWDLUmiPending != 0) ||
                    (itlAWDLTemplateChangeUS != 0 && itlAWDLTemplateChangeUS > a.last_tpl_us);
    if (ItlIwmAC8260::shouldKickReplyTe(in)) {
        a.reply_kick_pending = true;
        timeout_add_msec(&sc->sc_awdl_to, 1);
    }
#else
    (void)sc;
    (void)nowUS;
#endif
}

void ItlIwm::
iwm_awdl_time_event_notif(struct iwm_softc *sc, uint32_t uid, uint32_t action, uint32_t status)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled)
        return;
    // IWM_T2_V2_START_IMMEDIATELY notifications can arrive in the same RX batch as the CMD response,
    // before iwm_awdl_start_listen_te resumes and records a.te_uid; latch and replay them there.
    if (!a.te_active) {
        if (a.te_pending && uid != 0) {
            if (a.early_te_uid != uid) {
                a.early_te_uid = uid;
                a.early_te_action = action;
                a.early_te_status = status;
            } else {
                a.early_te_action |= action;
                if (status == 0)
                    a.early_te_status = 0;
            }
        }
        return;
    }
    if (a.te_uid != uid)
        return;

    const bool started = (action & IWM_TE_V2_NOTIF_HOST_EVENT_START) != 0 && status != 0;
    const bool ended = ItlIwmAC8260::iwmTeNotifEndsActive(
        action, status, IWM_TE_V2_NOTIF_HOST_EVENT_START, IWM_TE_V2_NOTIF_HOST_EVENT_END);
    if (started) {
        ++a.te_starts;
        if (a.recoveries > 0 && ++a.te_ok_since_rec >= 64U) {
            a.recoveries = 0;
            a.te_ok_since_rec = 0;
        }
        if (!ended) {
            const uint64_t startUS = iwmAwdlNowUS();
            itlAWDLNotifyWindow(getController(), true, a.channel, a.phy_width_80, startUS);
            iwm_awdl_drain_tx(sc, startUS, true);
        }
    }
    if (ended) {
        const uint64_t endUS = iwmAwdlNowUS();
        itlAWDLNotifyWindow(getController(), false, a.channel, a.phy_width_80, endUS);
        a.te_active = false;
        a.te_uid = 0;
        a.te_started_us = 0;
        a.last_te_end_us = endUS;
        if (action & IWM_TE_V2_NOTIF_HOST_EVENT_END)
            ++a.te_ends;
        // During verified bulk transfers only (never discovery), re-arm next TE after a 28 ms STA breather.
        if (a.consec_errors == 0 && (!a.recover_until_us || endUS >= a.recover_until_us) &&
            (!a.sta_pause_until_us || endUS >= a.sta_pause_until_us) &&
            sc->sc_ic.ic_mgt_timer == 0 &&
            ItlIwmAC8260::isBulkTransferActive(a.last_bulk_us, endUS) &&
            sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN)) {
            timeout_add_msec(&sc->sc_awdl_to, 28);
        }
    }
}

bool ItlIwm::
iwm_awdl_rx_observe(struct iwm_softc *sc, mbuf_t m, int chanidx, int rssiDbm)
{
    if (!sc->sc_awdl.enabled || !m)
        return false;

    const size_t len = mbuf_len(m);
    const uint8_t *bytes = mtod(m, const uint8_t *);
    if (len < 24 || !bytes)
        return false;

    if (ItlIwmAC8260::isAwdlActionFrame(bytes, len)) {
        ++sc->sc_awdl.rx_action;
        const uint64_t nowUS = iwmAwdlNowUS();
        const uint8_t *sa = bytes + 10;
        const bool fromPeer = !IEEE80211_IS_MULTICAST(sa) &&
            (!sc->sc_awdl.addr_known || !ItlIwmAC8260::sameMac(sa, sc->sc_awdl.awdl_addr));
        if (fromPeer) {
            IEEE80211_ADDR_COPY(sc->sc_awdl.last_peer_addr, sa);
            sc->sc_awdl.peer_known = true;
            sc->sc_awdl.last_peer_us = nowUS;
        }
#if defined(ITL_AWDL_NATIVE)
        size_t frameLen = ItlAWDL::trimZeroPadding(bytes, len);
        ItlAWDL::ActionFrame parsed;
        if (ItlAWDL::parseAction(bytes, frameLen, &parsed) == ItlAWDL::ParseResult::Valid) {
            if (fromPeer) {
                ItlAWDL::PeerSyncInfo ps {};
                const bool hasSync = ItlAWDL::peerSyncFromAction(bytes, frameLen, &ps);
                if (hasSync)
                    iwmAwdlPeerSched.note(ps, nowUS, sc->sc_awdl.channel);
                ItlAWDL::ElectionView ev {};
                if (ItlAWDL::electionFromAction(bytes, frameLen, &ev)) {
                    uint8_t peerVer = 0;
                    const int ver = ItlAWDL::electionVersionFromAction(bytes, frameLen, &peerVer) ?
                        static_cast<int>(peerVer) : -1;
                    iwmAwdlElection.note(sa, &ev, hasSync ? &ps : nullptr, nowUS, rssiDbm, chanidx > 14, ver);
                }
                iwmAwdlPeerSched.notePeerFrame(nowUS, chanidx > 0 ? static_cast<uint8_t>(chanidx) : 0);
            }
            // Caller owns copy: itlAWDLReceiveAction borrows it (single contiguous chunk + 4 trailing FCS bytes)
            // and must never free it. Always release copy here after the call returns.
            mbuf_t copy = getController()->allocatePacket(static_cast<uint32_t>(frameLen + 4));
            if (copy) {
                if (!mbuf_next(copy) && mbuf_data(copy) && mbuf_maxlen(copy) >= frameLen + 4) {
                    uint8_t *dst = mtod(copy, uint8_t *);
                    memcpy(dst, bytes, frameLen);
                    memset(dst + frameLen, 0, 4);
                    mbuf_setlen(copy, frameLen + 4);
                    mbuf_pkthdr_setlen(copy, frameLen + 4);
                    (void)itlAWDLReceiveAction(getController(), copy, frameLen,
                                               static_cast<uint32_t>(chanidx), rssiDbm);
                }
                mbuf_freem(copy);
            }
            // Peer just transmitted on our channel: reply now if a TE is active, otherwise kick a 1 ms reply TE.
            if (fromPeer) {
                if (sc->sc_awdl.te_active)
                    iwm_awdl_drain_tx(sc, nowUS, true);
                else
                    iwm_awdl_kick_reply_te(sc, nowUS);
            }
        }
#endif
        mbuf_freem(m);
        return true;
    }

    if (ItlIwmAC8260::isAwdlDataFrame(bytes, len)) {
        ++sc->sc_awdl.rx_data;
        const uint64_t nowUS = iwmAwdlNowUS();
        const uint8_t *da = bytes + 4;
        const uint8_t *sa = bytes + 10;
        const bool fromPeer = !IEEE80211_IS_MULTICAST(sa) &&
            (!sc->sc_awdl.addr_known || !ItlIwmAC8260::sameMac(sa, sc->sc_awdl.awdl_addr));
        const bool isMulticastDa = IEEE80211_IS_MULTICAST(da);
        const bool toUsUnicast = fromPeer && !isMulticastDa &&
            sc->sc_awdl.addr_known && ItlIwmAC8260::sameMac(da, sc->sc_awdl.awdl_addr);
        if (toUsUnicast || (fromPeer && isMulticastDa)) {
            IEEE80211_ADDR_COPY(sc->sc_awdl.last_peer_addr, sa);
            sc->sc_awdl.peer_known = true;
            sc->sc_awdl.last_peer_us = nowUS;
            iwmAwdlPeerSched.notePeerFrame(nowUS, chanidx > 0 ? static_cast<uint8_t>(chanidx) : 0);
        }
        // Only unicast data addressed to this Mac escalates quota/bulk mode; background multicast
        // mDNS or third-party peer transfers must not steal STA Wi-Fi airtime in crowded rooms.
        if (toUsUnicast) {
            sc->sc_awdl.last_data_us = nowUS;
            ItlIwmAC8260::noteAwdlBulkFrame(sc->sc_awdl.bulk_window_us, sc->sc_awdl.bulk_frames,
                                            sc->sc_awdl.last_bulk_us, nowUS);
        }
#if defined(ITL_AWDL_NATIVE)
        // observeDataFrame parses with includesFCS=true (subtracts 4 trailing bytes), matching ItlIwx.
        if (toUsUnicast || (fromPeer && isMulticastDa)) {
            const size_t total = mbuf_pkthdr_len(m);
            if (total + 4 > sizeof(sc->sc_awdl.rx_data_buf)) {
                static uint8_t oversizeLogs = 0;
                if (oversizeLogs < 4U) {
                    ++oversizeLogs;
                    XYLog("[iwm-awdl] rx data oversize total=%zu buf=%zu\n",
                          total, sizeof(sc->sc_awdl.rx_data_buf));
                }
            } else if (total >= 24 &&
                       mbuf_copydata(m, 0, total, sc->sc_awdl.rx_data_buf) == 0) {
                memset(sc->sc_awdl.rx_data_buf + total, 0, 4);
                itlAWDLObserveData(getController(), sc->sc_awdl.rx_data_buf, total + 4);
                if (toUsUnicast)
                    itlAWDLNoteExternalData(sa, true, nowUS);
            }
            if (sc->sc_awdl.te_active)
                iwm_awdl_drain_tx(sc, nowUS, false);
            else
                iwm_awdl_kick_reply_te(sc, nowUS, toUsUnicast);
        }
#endif
        mbuf_freem(m);
        return true;
    }

    if (ItlIwmAC8260::sameMac(bytes + 16, ItlIwmAC8260::kAwdlBssid))
        ++sc->sc_awdl.rx_other;

    return false;
}

void ItlIwm::
iwm_awdl_timeout(void *arg)
{
    struct iwm_softc *sc = static_cast<struct iwm_softc *>(arg);
    ItlIwm *that = container_of(sc, ItlIwm, com);
    that->iwm_awdl_tick(sc);
}

void ItlIwm::
iwm_awdl_tick(struct iwm_softc *sc)
{
    struct iwm_awdl_state &a = sc->sc_awdl;
    if (!a.enabled || sc->sc_fw_err || (sc->sc_flags & (IWM_FLAG_SHUTDOWN | IWM_FLAG_HW_ERR | IWM_FLAG_RFKILL)))
        return;

    struct ieee80211com *ic = &sc->sc_ic;
    const bool staAssociated = ic->ic_state == IEEE80211_S_RUN;
    const uint64_t nowUS = iwmAwdlNowUS();
    if (a.recover_until_us && nowUS < a.recover_until_us) {
        const uint64_t remMs = (a.recover_until_us - nowUS + 999ULL) / 1000ULL;
        const int waitMs = remMs > 5000ULL ? 5000 : (remMs < 50ULL ? 50 : static_cast<int>(remMs));
        if (sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN))
            timeout_add_msec(&sc->sc_awdl_to, waitMs);
        return;
    }
    a.recover_until_us = 0;
#if defined(ITL_AWDL_NATIVE)
    const bool wantAwdl = itlAWDLSyncOn != 0;
    const unsigned queuedTxCount = wantAwdl ? itlAWDLTransmitQueued(getController()) : 0U;
    const bool hasQueuedTx = queuedTxCount > 0U;
    const bool urgentSync = wantAwdl && (itlAWDLUmiPending != 0 ||
                                         (itlAWDLTemplateChangeUS != 0 && itlAWDLTemplateChangeUS > a.last_tpl_us));
#else
    const bool wantAwdl = false;
    const unsigned queuedTxCount = 0U;
    const bool hasQueuedTx = false;
    const bool urgentSync = false;
#endif
    const bool awdlWoke = wantAwdl && !a.want_awdl_prev;
    a.want_awdl_prev = wantAwdl;
    if (hasQueuedTx || urgentSync || awdlWoke)
        a.last_tx_req_us = nowUS;
    const bool peerRecent = a.peer_known && a.last_peer_us != 0 &&
                            nowUS >= a.last_peer_us && (nowUS - a.last_peer_us) < 10000000ULL;
    const bool txRecent = a.last_tx_req_us != 0 && nowUS >= a.last_tx_req_us &&
                          (nowUS - a.last_tx_req_us) < 3000000ULL;
    const bool handshakeActive = peerRecent && txRecent;
    const bool dataActive = ItlAWDL::dataRecentlyActive(a.last_data_us != 0, nowUS, a.last_data_us);
    const bool bulkActive = ItlIwmAC8260::isBulkTransferActive(a.last_bulk_us, nowUS) ||
                            (handshakeActive && queuedTxCount >= 4U);
    const int staRssiDbm = (staAssociated && ic->ic_bss && ic->ic_bss->ni_rssi > 0) ?
        (IWM_MIN_DBM + static_cast<int>(ic->ic_bss->ni_rssi)) : 0;
    const bool weakStaRssi = staRssiDbm < -78;
    const ItlIwmAC8260::AwdlCoexWindow win = ItlIwmAC8260::computeAwdlWindow(
        staAssociated, a.duration_override_tu, dataActive, bulkActive, handshakeActive,
        txRecent || urgentSync, weakStaRssi);

    // Yield immediately to scans and association handshakes so 2.4/5 GHz STA never stalls.
    const bool busy = (sc->sc_flags & (IWM_FLAG_SCANNING | IWM_FLAG_BGSCAN | IWM_FLAG_TE_ACTIVE)) != 0 ||
                      ic->ic_state == IEEE80211_S_AUTH ||
                      ic->ic_state == IEEE80211_S_ASSOC;
    const bool mcastDue = iwmAwdlMcastRepeats.due(nowUS) != nullptr;
    const bool mcastPending = mcastDue || iwmAwdlHasPendingMcastRepeat();

    static constexpr uint8_t kIwmAwdlMaxConsecErrors = 5;
    const int generation = sc->sc_generation;
    const bool awdlEngaged = !staAssociated || dataActive || bulkActive || handshakeActive ||
                             txRecent || hasQueuedTx || mcastPending || urgentSync;
    const uint32_t minAfterGapMs = win.listenDurationTU +
        (dataActive ? 28U : (staAssociated ? (handshakeActive ? 32U : (txRecent ? 88U : 360U)) : 20U));
    const bool hasPeerTiming = awdlEngaged && iwmAwdlPeerSched.timingUsable(nowUS, true);
    const bool inAwStart = hasPeerTiming && iwmAwdlPeerSched.inPresentAwStart(nowUS, 12000ULL, true);
    const uint64_t aheadNowUS = hasPeerTiming ? iwmAwdlPeerSched.usUntilPresentAw(nowUS, true) : 0;
    const uint64_t aheadAfterGapUS = hasPeerTiming ?
        iwmAwdlPeerSched.usUntilPresentAw(nowUS + static_cast<uint64_t>(minAfterGapMs) * 1000ULL, true) : 0;
    const ItlIwmAC8260::AwdlAlignedTick aligned = ItlIwmAC8260::computeAlignedTick(
        hasPeerTiming, inAwStart, aheadNowUS, aheadAfterGapUS, minAfterGapMs, win.tickIntervalMs);
    uint32_t nextTickMs = aligned.delayMs;
    const uint32_t fastCapMs = (!staAssociated || handshakeActive || dataActive) ? 68U : (txRecent ? 120U : 200U);
    if ((mcastPending || hasQueuedTx || urgentSync) && nextTickMs > fastCapMs)
        nextTickMs = fastCapMs;

    ++a.tick_count;
    const bool replyKick = a.reply_kick_pending;
    a.reply_kick_pending = false;
#if defined(ITL_AWDL_NATIVE)
    // Keep awdl0 Skywalk TX completion queue drained even while waiting for a Time Event or scan.
    (void)itlAWDLServiceTransmit(getController());
#endif
    const bool unstuck = ItlIwmAC8260::isTeStuck(a.te_active, a.te_started_us, nowUS);
    if (unstuck) {
        iwm_awdl_stop_listen_te(sc);
        if (nextTickMs < 120U)
            nextTickMs = 120U;
    }

    const bool staPaused = (ic->ic_mgt_timer != 0) ||
                           (a.sta_pause_until_us != 0 && nowUS < a.sta_pause_until_us);
    if (!staPaused)
        a.sta_pause_until_us = 0;

    if (staPaused) {
        if (a.te_active)
            iwm_awdl_stop_listen_te(sc);
        if (a.quota_active) {
            iwm_awdl_sync_quota(sc, false, false);
            if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
                return;
        }
        uint32_t waitMs = 250U;
        if (ic->ic_mgt_timer == 0 && a.sta_pause_until_us > nowUS) {
            const uint64_t remMs = (a.sta_pause_until_us - nowUS + 999ULL) / 1000ULL;
            if (remMs < 250ULL)
                waitMs = remMs < 25ULL ? 25U : static_cast<uint32_t>(remMs);
        }
        if ((a.tick_count & 0x0fU) == 0)
            iwm_awdl_publish_diag(sc);
        if (sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN))
            timeout_add_msec(&sc->sc_awdl_to, static_cast<int>(waitMs));
        return;
    }

    // Keep 64/64 quota alive for 5 s after verified unicast AirDrop data so incoming ASK -> Accept
    // -> UPLOAD does not lose airtime while the user clicks Accept on the prompt.
    const bool holdHighQuota = a.last_data_us != 0 && nowUS >= a.last_data_us &&
                               (nowUS - a.last_data_us) < 5000000ULL;
    // Keep 128/0 (100% STA Wi-Fi) while idle or hearing only background beacons/mDNS;
    // enable 64/64 only for verified unicast AirDrop data or active bulk TX bursts.
    const bool wantQuota = staAssociated && wantAwdl &&
                           (bulkActive || dataActive || holdHighQuota);

    if (!wantQuota && a.quota_active) {
        iwm_awdl_sync_quota(sc, false, false);
        if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
            return;
    }

    if (!busy && wantAwdl && !a.te_active && !unstuck) {
        bool stepFailed = false;
        if (!a.mac_active || !a.binding_active || !a.sta_active || !a.txq_active) {
            if (iwm_awdl_setup_context(sc, a.channel) != 0)
                stepFailed = true;
        }
        if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
            return;
        if (!stepFailed && wantQuota && a.binding_active && a.listener_active && !a.quota_failed &&
            (!a.quota_active || !a.quota_high)) {
            iwm_awdl_sync_quota(sc, true, true);
            if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
                return;
        }
        if (!stepFailed && a.mac_active && a.addr_known && !a.addr_applied) {
            const int addrErr = a.listener_active ?
                iwm_awdl_send_listener_mac(sc, IWM_FW_CTXT_ACTION_MODIFY) :
                iwm_awdl_send_mac_ctxt(sc, IWM_FW_CTXT_ACTION_MODIFY);
            if (addrErr == 0)
                a.addr_applied = true;
            if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
                return;
        }
        if (!stepFailed && staAssociated && a.mac_active && a.phy_width_80 &&
            ItlIwmAC8260::awdlOverlapsSta80MHzBlock(a.channel, iwmAwdlStaChannel(sc))) {
            struct iwm_phy_ctxt *phy = &sc->sc_phyctxt[a.phy_id];
            if (iwm_awdl_phy_ctxt(sc, phy, a.channel, IWM_FW_CTXT_ACTION_MODIFY, false) == 0) {
                a.phy_width_80 = false;
                a.phy80_reason = 6;
#if defined(ITL_AWDL_NATIVE)
                itlAWDLSetChannelClass(0U);
#endif
            }
            if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
                return;
        }
        if (!stepFailed && a.mac_active && a.binding_active &&
            (aligned.startNow || bulkActive || replyKick || hasQueuedTx || mcastDue || urgentSync)) {
            if (iwm_awdl_start_listen_te(sc, win.listenDurationTU) != 0)
                stepFailed = true;
        }
        if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
            return;
        if (stepFailed) {
            const ItlIwmAC8260::AwdlErrorAction act =
                ItlIwmAC8260::computeAwdlErrorAction(++a.consec_errors, a.recoveries, kIwmAwdlMaxConsecErrors);
            if (act.teardown) {
                if (a.recoveries < 255U)
                    ++a.recoveries;
                ++a.total_recoveries;
                a.te_ok_since_rec = 0;
                a.consec_errors = 0;
                XYLog("%s: AWDL coex transient errors; soft cooldown %u ms #%u\n",
                      DEVNAME(sc), static_cast<unsigned>(act.delayMs), static_cast<unsigned>(a.total_recoveries));
                iwm_awdl_stop_listen_te(sc);
                iwm_awdl_sync_quota(sc, false, false);
                if (generation != sc->sc_generation || (sc->sc_flags & IWM_FLAG_SHUTDOWN))
                    return;
                a.recover_until_us = iwmAwdlNowUS() + static_cast<uint64_t>(act.delayMs) * 1000ULL;
                iwm_awdl_publish_diag(sc);
                if (sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN))
                    timeout_add_msec(&sc->sc_awdl_to, static_cast<int>(act.delayMs));
                return;
            }
            nextTickMs = act.delayMs;
        } else {
            a.consec_errors = 0;
        }
    } else if (!busy && wantAwdl && a.te_active && (hasQueuedTx || mcastDue || urgentSync)) {
        iwm_awdl_drain_tx(sc, nowUS, urgentSync);
    }

    if ((a.tick_count & 0x0fU) == 0)
        iwm_awdl_publish_diag(sc);

    if (sc->sc_awdl_to && !(sc->sc_flags & IWM_FLAG_SHUTDOWN))
        timeout_add_msec(&sc->sc_awdl_to, static_cast<int>(nextTickMs));
}

void ItlIwm::
iwm_awdl_on_hw_up(struct iwm_softc *sc)
{
    IOWorkLoop *loop = getMainWorkLoop();
    IOCommandGate *gate = getMainCommandGate();
    if (loop && gate && !loop->inGate()) {
        gate->runAction(
            [](OSObject *, void *arg0, void *arg1, void *, void *) -> IOReturn {
                static_cast<ItlIwm *>(arg0)->iwm_awdl_on_hw_up(static_cast<struct iwm_softc *>(arg1));
                return kIOReturnSuccess;
            }, this, sc);
        return;
    }
    iwm_awdl_init_flags(sc);
    // Re-arm AWDL after firmware reload / Wi-Fi toggle if boot-args enabled it.
    sc->sc_awdl.enabled = sc->sc_awdl.configured_enabled;
    if (!sc->sc_awdl.enabled)
        return;

    // Re-evaluate channel after NVM has loaded (iwm_attach ran before sku_cap_band_52GHz_enable was populated).
    sc->sc_awdl.channel = ItlIwmAC8260::selectAwdlChannel(
        sc->sc_awdl.req_channel,
        sc->sc_nvm.sku_cap_band_52GHz_enable != 0);
    sc->sc_awdl.phy80_reason = 0;
    sc->sc_awdl.phy_width_80 = iwmAwdlCanUse80MHz(sc, sc->sc_awdl.channel, &sc->sc_awdl.phy80_reason);
    iwmAwdlElection.reset();
    iwmAwdlPeerSched.assumeZero = true;
    iwmAwdlPeerSched.reset();
    iwmAwdlDataRate = ItlAWDL::DataRateState {};
    iwmAwdlDataRate.top = sc->sc_awdl.ht_disabled ? ItlAWDL::kLegacyRateTop : 9U;
    iwmAwdlDataRate.failedStep = iwmAwdlDataRate.top + 1U;
    iwmAwdlMcastRepeats.reset();
#if defined(ITL_AWDL_NATIVE)
    itlAWDLSetFixedChannel(sc->sc_awdl.channel);
    itlAWDLSetChannelClass(sc->sc_awdl.phy_width_80 ? 128U : 0U);
    itlAWDLSetExternalClock(nullptr, nullptr, 0);
    itlAWDLResetExternalData();
    (void)itlAWDLNoteCardStreams(&sc->sc_ic);
#endif
    sc->sc_awdl.mac_active = false;
    sc->sc_awdl.listener_active = false;
    sc->sc_awdl.binding_active = false;
    sc->sc_awdl.sta_active = false;
    sc->sc_awdl.sta_mimo2 = false;
    sc->sc_awdl.quota_wanted = false;
    sc->sc_awdl.quota_active = false;
    sc->sc_awdl.quota_high = false;
    sc->sc_awdl.quota_failed = false;
    sc->sc_awdl.sta_bmiss_pauses = 0;
    sc->sc_awdl.sta_pause_until_us = 0;
    sc->sc_awdl.txq_active = false;
    sc->sc_awdl.te_active = false;
    sc->sc_awdl.te_pending = false;
    sc->sc_awdl.reply_kick_pending = false;
    sc->sc_awdl.want_awdl_prev = false;
    sc->sc_awdl.addr_applied = false;
    sc->sc_awdl.peer_known = false;
    sc->sc_awdl.elect_following = false;
    sc->sc_awdl.elect_clock_valid = false;
    sc->sc_awdl.te_started_us = 0;
    sc->sc_awdl.last_te_end_us = 0;
    sc->sc_awdl.last_data_us = 0;
    sc->sc_awdl.last_tx_req_us = 0;
    sc->sc_awdl.bulk_window_us = 0;
    sc->sc_awdl.last_bulk_us = 0;
    sc->sc_awdl.bulk_frames = 0;
    sc->sc_awdl.last_peer_us = 0;
    sc->sc_awdl.last_sync_tx_us = 0;
    sc->sc_awdl.last_tpl_us = 0;
    sc->sc_awdl.recover_until_us = 0;
    sc->sc_awdl.te_uid = 0;
    sc->sc_awdl.early_te_uid = 0;
    sc->sc_awdl.early_te_action = 0;
    sc->sc_awdl.early_te_status = 1U;
    sc->sc_awdl.consec_errors = 0;
    sc->sc_awdl.recoveries = 0;
    sc->sc_awdl.te_ok_since_rec = 0;
    memset(sc->sc_awdl.tx_is_udata, 0, sizeof(sc->sc_awdl.tx_is_udata));

    if (sc->sc_awdl_to)
        timeout_add_msec(&sc->sc_awdl_to, 250);
    iwm_awdl_publish_diag(sc);
}

void ItlIwm::
iwm_awdl_on_stop(struct iwm_softc *sc)
{
    if (!sc->sc_awdl.enabled)
        return;
    iwmAwdlElection.reset();
    iwmAwdlPeerSched.reset();
    iwmAwdlDataRate = ItlAWDL::DataRateState {};
    iwmAwdlMcastRepeats.reset();
#if defined(ITL_AWDL_NATIVE)
    itlAWDLNotifyWindow(getController(), false, sc->sc_awdl.channel, sc->sc_awdl.phy_width_80, iwmAwdlNowUS());
    itlAWDLSetExternalClock(nullptr, nullptr, 0);
    itlAWDLResetExternalData();
#endif
    iwm_awdl_teardown_context(sc);
    iwm_awdl_publish_diag(sc);
}
