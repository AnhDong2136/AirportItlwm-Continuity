// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef AIRPORT_ITLWM_IWM_AWDL_HPP
#define AIRPORT_ITLWM_IWM_AWDL_HPP

#include "Airport/Apple80211.h"
#if defined(AIRPORT_WCL) && __IO80211_TARGET == __MAC_15_2
#include "Airport/macOS15/IO80211AWDLProtocol.h"
#include "AWDL/DataFrame.hpp"
#include "AWDL/NativeFrame.hpp"
#include "AWDL/NativePeer.hpp"
#include "AWDL/ServiceMerge.hpp"
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOLocks.h>
#include <sys/kpi_mbuf.h>

class ItlIwm;
class AirportItlwmEthernetInterface;
class AirportItlwmLLWInterface;

bool itlAWDLBuildAllowed();

// Minimal Sequoia IO80211AWDLProtocol interface wired exclusively to hal_iwm's
// hardware-verified AC 8260/8265 single-radio AWDL engine (itlwm/hal_iwm/iwm_awdl.cpp).
// Strictly opt-in via boot-arg `-iwmawdltest` (disabled by `-iwmawdloff`/`-itlawdloff`).
class AirportItlwmIwmAWDLInterface : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(AirportItlwmIwmAWDLInterface)
public:
    bool init(IO80211Controller *, ether_addr *, unsigned, const char *) override;
    bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;
    IOReturn setMacAddress(ether_addr &) override;
    IOReturn getHardwareAddress(ether_addr *) override;
    const char *getBSDNamePrefix() override { return "awdl"; }
    SInt32 setInterfaceEnable(bool) override;
    IOReturn setMulticastAddresses(const ether_addr *, unsigned) override { return kIOReturnSuccess; }
    void bindBSD(AirportItlwmEthernetInterface *interface) { bsd = interface; }
    void bindLLW(AirportItlwmLLWInterface *interface, AirportItlwmEthernetInterface *legacyBSD) {
        llwInterface = interface;
        llwBSD = legacyBSD;
    }
    IOReturn enqueueLLWFrame(mbuf_t packet);
    bool continuityMediaActive() const;
    void notifyInfrastructureReady();
    void noteAWDLDriverReset();
    IOReturn submitOutputPackets();
    void noteCountryCode(const char *cc);

    // Bridge callbacks invoked by itlwm/hal_iwm/iwm_awdl.cpp under workloop gate
    IOReturn receiveActionFrame(mbuf_t packet, size_t frameLength, uint32_t channel, int32_t rssi);
    void observeDataFrame(const uint8_t *frame, size_t length);
    IOReturn buildSyncProbe(mbuf_t *packet, uint64_t nowUS);
    IOReturn buildTransmit(mbuf_t *packet);
    unsigned transmitQueuedCount() const;
    bool serviceTransmit();
    void noteExternalData(const uint8_t *peerMac, bool isRx, uint64_t nowUS);
    void resetExternalData();
    void notifyWindow(bool start, uint32_t channel, bool width80, uint64_t nowUS);
    void setFixedChannel(unsigned ch);
    void setChannelClass(unsigned cls);

    // IO80211AWDLProtocol pure virtuals (Sequoia 15.2-15.8.x ABI)
    IOReturn getSSID(apple80211_ssid_data *) override;
    IOReturn getCHANNEL(apple80211_channel_data *) override;
    IOReturn getBSSID(apple80211_bssid_data *) override;
    IOReturn getSTATE(apple80211_state_data *) override;
    IOReturn getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *) override;
    IOReturn getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *) override;
    IOReturn getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *) override;
    IOReturn getAWDL_ELECTION_ID(apple80211_awdl_election_id *) override;
    IOReturn getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *) override;
    IOReturn getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *) override;
    IOReturn getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *) override;
    IOReturn getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *) override;
    IOReturn getAWDL_SYNC_STATE(apple80211_awdl_sync_state *) override;
    IOReturn getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *) override;
    IOReturn getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *) override;
    IOReturn getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *) override;
    IOReturn getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *) override;
    IOReturn getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *) override;
    IOReturn getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *) override;
    IOReturn getAWDL_MIN_RATE(apple80211_awdl_min_rate *) override;
    IOReturn getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *) override;
    IOReturn getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *) override;
    IOReturn getAWDL_DEV_STATS(apple80211_awdl_dev_stats *) override;
    IOReturn getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *) override;
    IOReturn getAWDL_CCA(apple80211_awdl_cca *) override;
    IOReturn getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *) override;
    IOReturn getLLW_PARAMS(apple80211_llw_params *) override;

    IOReturn setSSID(apple80211_ssid_data *) override;
    IOReturn setCHANNEL(apple80211_channel_data *) override;
    IOReturn setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *) override;
    IOReturn setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *) override;
    IOReturn setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *) override;
    IOReturn setAWDL_ELECTION_ID(apple80211_awdl_election_id *) override;
    IOReturn setAWDL_BSSID(apple80211_awdl_bssid *) override;
    IOReturn setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *) override;
    IOReturn setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *) override;
    IOReturn setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *) override;
    IOReturn setAWDL_SYNC_STATE(apple80211_awdl_sync_state *) override;
    IOReturn setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *) override;
    IOReturn setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *) override;
    IOReturn setPEER_CACHE_CONTROL(apple80211_peer_cache_control *) override;
    IOReturn setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *) override;
    IOReturn setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *) override;
    IOReturn setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *) override;
    IOReturn setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *) override;
    IOReturn setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *) override;
    IOReturn setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *) override;
    IOReturn setAWDL_MIN_RATE(apple80211_awdl_min_rate *) override;
    IOReturn setAWDL_ENCRYPTION_KEYS(apple80211_key *) override;
    IOReturn setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *) override;
    IOReturn setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *) override;
    IOReturn setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period *) override;
    IOReturn setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *) override;
    IOReturn setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config *) override;
    IOReturn setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config *) override;
    IOReturn setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create *) override;
    IOReturn setAWDL_OOB_SEC_PAYLOAD_REQUEST(apple80211_awdl_af_sec_payload_request *) override;
    IOReturn setLLW_PARAMS(apple80211_llw_params *) override;
    IOReturn setTX_RATE(apple80211_tx_rate *) override;
    IOReturn setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection *) override;
    IOReturn setPSF_DWELL(apple80211_awdl_psf_dwell_params *) override;
    IOReturn setAWDL_CONFIG(apple80211_awdl_config_request *) override;
    IOReturn setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg *) override;

private:
    static constexpr size_t kMaxTemplateLen = 1828;
    static constexpr size_t kTxRingCapacity = 32;
    static constexpr size_t kMaxEthFrameLen = 1514;
    struct TxSlot {
        uint8_t bytes[kMaxEthFrameLen];
        uint16_t length;
    };

    void updateLinkState(bool up);
    void syncNativeReady(bool ready);
    void syncLLWLinkState();
    void publishDiag(bool force = false);
    void tick();
    void drainTxQueue();
    void postNativeWindowStart(uint32_t ch, bool width80, uint64_t nowUS);
    void postNativeWindowEnd(uint64_t nowUS);
    void notifyNativeDataPeer(const uint8_t *peerMac, bool transmit, size_t ethBytes, uint64_t nowUS);

    enum class IoctlId : unsigned {
        getSSID = 0,
        getCHANNEL,
        getBSSID,
        getSTATE,
        getAWDL_SYNC_PARAMS,
        getAWDL_SYNC_ENABLED,
        getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS,
        getAWDL_ELECTION_ID,
        getAWDL_ELECTION_METRIC,
        getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE,
        getPEER_CACHE_MAXIMUM_SIZE,
        getAWDL_MASTER_CHANNEL,
        getAWDL_SYNC_STATE,
        getAWDL_ELECTION_RSSI_THRESHOLDS,
        getAWDL_PRESENCE_MODE,
        getAWDL_ELECTION_PARAMS,
        getAWDL_DEVICE_CAPABILITIES,
        getAWDL_SECONDARY_MASTER_CHANNEL,
        getAWDL_AF_TX_MODE,
        getAWDL_MIN_RATE,
        getAWDL_ENCRYPTION_TYPE,
        getAWDL_TXCAL_PERIOD,
        getAWDL_DEV_STATS,
        getAWDL_DFSP_CONFIG,
        getAWDL_CCA,
        getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES,
        getLLW_PARAMS,
        setSSID,
        setCHANNEL,
        setAWDL_SYNC_PARAMS,
        setAWDL_SYNC_ENABLED,
        setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS,
        setAWDL_ELECTION_ID,
        setAWDL_BSSID,
        setAWDL_ELECTION_METRIC,
        setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE,
        setAWDL_MASTER_CHANNEL,
        setAWDL_SYNC_STATE,
        setAWDL_ELECTION_RSSI_THRESHOLDS,
        setAWDL_PRESENCE_MODE,
        setPEER_CACHE_CONTROL,
        setAWDL_OOB_REQUEST,
        setAWDL_SYNC_FRAME_TEMPLATE,
        setAWDL_ELECTION_PARAMS,
        setAWDL_PEER_TRAFFIC_REGISTRATION,
        setAWDL_SECONDARY_MASTER_CHANNEL,
        setAWDL_AF_TX_MODE,
        setAWDL_MIN_RATE,
        setAWDL_ENCRYPTION_KEYS,
        setAWDL_ENCRYPTION_TYPE,
        setAWDL_OOB_AUTO_REQUEST,
        setAWDL_TXCAL_PERIOD,
        setAWDL_AWDL_ADVERTISERS,
        setAWDL_DFSP_CONFIG,
        setAWDL_DFSP_UCSA_CONFIG,
        setCOMPANION_SKYWALK_IF_CREATE,
        setAWDL_OOB_SEC_PAYLOAD_REQUEST,
        setLLW_PARAMS,
        setTX_RATE,
        setP2P_COEX_PROTECTION,
        setPSF_DWELL,
        setAWDL_CONFIG,
        setAWDL_RTG_PEER_STATS_CONFIG,
        Count
    };
    static_assert(static_cast<unsigned>(IoctlId::Count) <= 64, "IoctlId bitmask must fit uint64_t");

    static const char *ioctlName(IoctlId id);
    IOReturn request(IoctlId id, void *data);
    IOReturn handle(IoctlId id, void *data);
    void recordIoctl(IoctlId id, IOReturn ret);
    IOReturn handleCompanionSkywalkCreate(apple80211_companion_skywalk_if_create *data);
    IOReturn handleGetLLWParams(apple80211_llw_params *out);
    IOReturn handleSetLLWParams(const apple80211_llw_params *in);

    ItlIwm *radio;
    AirportItlwmEthernetInterface *bsd;
    AirportItlwmLLWInterface *llwInterface;
    AirportItlwmEthernetInterface *llwBSD;
    IOTimerEventSource *timer;
    ether_addr address;
    bool interfaceEnabled;
    bool linkUp;
    bool nativeSyncReady;
    bool stopping;
    bool llwActive;
    bool llwLinkUp;
    bool llwParamsConfigured;
    bool llwParamsEnabled;
    bool nativeSequenceValid;
    int reportedLinkQuality;
    uint32_t llwCreateRequests;
    uint32_t llwDestroyRequests;
    uint32_t llwParamsGetCalls;
    uint32_t llwParamsSetCalls;
    uint32_t setEnableCalls;
    SInt32 setEnableLast;
    uint64_t ioctlSeen;
    uint64_t ioctlUnsupported;
    uint64_t ioctlFailed;
    uint32_t ioctlCalls;

    // Requested AWDL parameters from IO80211AWDLPeerManager
    bool syncEnabled;
    uint32_t fixedChannel;
    uint32_t channelClass;
    apple80211_awdl_sync_params syncParams;
    apple80211_awdl_sync_state syncState;
    apple80211_awdl_extension_state_machine_parameter extParams;
    apple80211_awdl_election_id electionId;
    apple80211_awdl_election_metric electionMetric;
    apple80211_awdl_sync_channel_sequence channelSequence;
    apple80211_awdl_sync_channel_sequence nativeSequence;
    apple80211_awdl_master_channel masterChannel;
    apple80211_awdl_secondary_master_channel secondaryMasterChannel;
    apple80211_awdl_election_rssi_thresholds rssiThresholds;
    apple80211_awdl_presence_mode presenceMode;
    apple80211_awdl_election_params electionParams;
    apple80211_awdl_af_tx_mode afTxMode;
    apple80211_llw_params llwParams;
    uint8_t minRateMbps;

    // MI / PSF frame template and one-shot UMI request
    uint8_t staticTemplate[kMaxTemplateLen];
    size_t staticTemplateLen;
    uint8_t miTemplate[kMaxTemplateLen];
    size_t miTemplateLen;
    uint8_t umiTemplate[kMaxTemplateLen];
    size_t umiTemplateLen;
    uint8_t umiPeer[6];
    bool umiReady;
    uint64_t umiStoredUS;
    uint16_t probeSequence;
    uint16_t dataSequence;
    uint16_t awdlDataSeq;
    uint32_t syncMIBuilt;
    uint32_t syncPSFBuilt;
    uint32_t syncFallbackBuilt;
    uint32_t actionDelivered;
    uint32_t actionDropped;
    uint32_t rxDataDelivered;
    uint32_t rxDataDropped;
    uint32_t txQueuedCount;
    uint32_t txBuiltCount;
    uint32_t txDroppedCount;
    uint64_t lastPeerNotifyUS;
    bool nativeWindowOpen;
    uint32_t nativeWindowCounter;
    uint32_t nativeWindowChannel;
    uint32_t nativeWindowStarts;
    uint32_t nativeWindowEnds;
    uint32_t nativeWindowErrors;
    uint32_t peerReachabilityChanges;
    uint32_t nativeDataPeerNotifications;
    uint32_t nativeDataPeerMisses;
    uint32_t nativeDataPeerLockMisses;
    uint32_t seqSetCalls;
    uint32_t seqGetCalls;

    AirportAWDL::ServiceMergeCache serviceMerge;

    // Simple FIFO of Ethernet packets pulled from awdl0 if_snd
    TxSlot txRing[kTxRingCapacity];
    unsigned txHead;
    unsigned txTail;
    unsigned txUsed;
};

#endif
#endif // AIRPORT_ITLWM_IWM_AWDL_HPP
