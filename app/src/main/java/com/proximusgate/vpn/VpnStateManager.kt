package com.proximusgate.vpn

import com.proximusgate.data.ProxyProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING
}

data class VpnUiState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val activeProxy: ProxyProfile? = null,
    val detectedCountry: String = "",
    val detectedCountryCode: String = "",
    val detectedIp: String = "",
    val statusMessage: String = ""
)

object VpnStateManager {
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    fun update(transform: (VpnUiState) -> VpnUiState) {
        _state.value = transform(_state.value)
    }

    fun reset() {
        _state.value = VpnUiState()
    }
}
