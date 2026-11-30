package main

/*
#include <jni.h>
#include <stdlib.h>

static const char* jstr_to_cstr(JNIEnv* env, jstring jstr) {
    if (jstr == NULL) {
        return NULL;
    }
    return (*env)->GetStringUTFChars(env, jstr, NULL);
}

static void release_cstr(JNIEnv* env, jstring jstr, const char* cstr) {
    if (jstr != NULL && cstr != NULL) {
        (*env)->ReleaseStringUTFChars(env, jstr, cstr);
    }
}
*/
import "C"

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

var (
	engineMu     sync.Mutex
	isRunning    bool
	activeBridge *LocalBridge
)

func stopInternal() {
	if isRunning {
		engine.Stop()
		isRunning = false
	}
	if activeBridge != nil {
		activeBridge.Close()
		activeBridge = nil
	}
}

//export Java_com_proximusgate_vpn_Tun2SocksBridge_nativeStart
func Java_com_proximusgate_vpn_Tun2SocksBridge_nativeStart(
	env *C.JNIEnv,
	clazz C.jclass,
	tunFd C.jint,
	mtu C.jint,
	proxyUrl C.jstring,
	useDohDns C.jint,
) C.jint {
	cStr := C.jstr_to_cstr(env, proxyUrl)
	if cStr == nil {
		return -1
	}
	rawProxy := strings.TrimSpace(C.GoString(cStr))
	C.release_cstr(env, proxyUrl, cStr)

	parsed, err := url.Parse(rawProxy)
	if err != nil || parsed.Host == "" {
		return -2
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "socks5" && scheme != "http" && scheme != "https" {
		return -3
	}

	engineMu.Lock()
	defer engineMu.Unlock()

	stopInternal()

	effectiveProxy := rawProxy

	// HTTP/HTTPS proxies do not support UDP natively (so DNS over UDP/53 would fail),
	// and users on SOCKS5 can also opt into DoH DNS via proxy.
	// In both cases we spin up a lightweight local SOCKS5 bridge that tunnels TCP
	// through the upstream proxy and resolves DNS (UDP/53) via DoH through the proxy.
	if scheme == "http" || scheme == "https" || useDohDns != 0 {
		bridge, bErr := StartLocalBridge(parsed)
		if bErr != nil {
			return -4
		}
		activeBridge = bridge
		effectiveProxy = fmt.Sprintf("socks5://%s", bridge.Addr())
	}

	tunMtu := int(mtu)
	if tunMtu < 1280 || tunMtu > 65535 {
		tunMtu = 1500
	}

	key := &engine.Key{
		MTU:        tunMtu,
		Proxy:      effectiveProxy,
		Device:     fmt.Sprintf("fd://%d", int(tunFd)),
		LogLevel:   "warn",
		UDPTimeout: 60 * time.Second,
	}

	engine.Insert(key)
	engine.Start()
	isRunning = true
	return 0
}

//export Java_com_proximusgate_vpn_Tun2SocksBridge_nativeStop
func Java_com_proximusgate_vpn_Tun2SocksBridge_nativeStop(
	env *C.JNIEnv,
	clazz C.jclass,
) {
	engineMu.Lock()
	defer engineMu.Unlock()
	stopInternal()
}

func main() {}
