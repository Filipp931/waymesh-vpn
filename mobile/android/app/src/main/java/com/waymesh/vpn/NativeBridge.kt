package com.waymesh.vpn

internal object NativeBridge {
    init { System.loadLibrary("waymesh_mobile") }

    @JvmStatic external fun start(fd: Int, profile: ByteArray): Int
    @JvmStatic external fun stop()
    @JvmStatic external fun status(): Int
}
