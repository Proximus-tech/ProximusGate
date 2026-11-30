package com.proximusgate.vpn

object Tun2SocksBridge {
    @Volatile
    private var loaded = false

    private fun ensureLoaded() {
        if (!loaded) {
            synchronized(this) {
                if (!loaded) {
                    System.loadLibrary("tun2socks")
                    loaded = true
                }
            }
        }
    }

    fun start(tunFd: Int, mtu: Int, proxyUrl: String, useDohDns: Boolean): Int {
        ensureLoaded()
        return nativeStart(tunFd, mtu, proxyUrl, if (useDohDns) 1 else 0)
    }

    fun stop() {
        if (loaded) {
            nativeStop()
        }
    }

    @JvmStatic
    private external fun nativeStart(tunFd: Int, mtu: Int, proxyUrl: String, useDohDns: Int): Int

    @JvmStatic
    private external fun nativeStop()
}
