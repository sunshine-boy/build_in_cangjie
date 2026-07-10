// ExtremalOrdersLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ExtremalOrdersLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

class ExtremalOrdersLvl1 {

    static public func populateExtremal(order: QuatExtremalMaximalOrder, q: Int64, latDenom: Ibz, b00: Ibz, b01: Ibz, b02: Ibz, b03: Ibz, b10: Ibz, b11: Ibz, b12: Ibz, b13: Ibz, b20: Ibz, b21: Ibz, b22: Ibz, b23: Ibz, b30: Ibz, b31: Ibz, b32: Ibz, b33: Ibz, zDenom: Ibz, z0: Ibz, z1: Ibz, z2: Ibz, z3: Ibz, tDenom: Ibz, t0: Ibz, t1: Ibz, t2: Ibz, t3: Ibz) {
    order.q = q
    Ibz.copy(order.order.denom, latDenom)
    Ibz.copy(order.order.basis[0][0], b00)
    Ibz.copy(order.order.basis[0][1], b01)
    Ibz.copy(order.order.basis[0][2], b02)
    Ibz.copy(order.order.basis[0][3], b03)
    Ibz.copy(order.order.basis[1][0], b10)
    Ibz.copy(order.order.basis[1][1], b11)
    Ibz.copy(order.order.basis[1][2], b12)
    Ibz.copy(order.order.basis[1][3], b13)
    Ibz.copy(order.order.basis[2][0], b20)
    Ibz.copy(order.order.basis[2][1], b21)
    Ibz.copy(order.order.basis[2][2], b22)
    Ibz.copy(order.order.basis[2][3], b23)
    Ibz.copy(order.order.basis[3][0], b30)
    Ibz.copy(order.order.basis[3][1], b31)
    Ibz.copy(order.order.basis[3][2], b32)
    Ibz.copy(order.order.basis[3][3], b33)
    Ibz.copy(order.z.denom, zDenom)
    Ibz.copy(order.z.coord[0], z0)
    Ibz.copy(order.z.coord[1], z1)
    Ibz.copy(order.z.coord[2], z2)
    Ibz.copy(order.z.coord[3], z3)
    Ibz.copy(order.t.denom, tDenom)
    Ibz.copy(order.t.coord[0], t0)
    Ibz.copy(order.t.coord[1], t1)
    Ibz.copy(order.t.coord[2], t2)
    Ibz.copy(order.t.coord[3], t3)
    }

    static public func populateAlternates() {
    // EXTREMAL_ORDERS[1] (q = 5)
    (q = 5)        populateExtremal(EXTREMAL_ORDERS[1], 5,            Ibz.fromMpLimbs(2, new long[]{ 0x0000000000000000L, 0x1000000000000000L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0x0000000000000000L, 0x1000000000000000L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x0000000000000000L, 0x0800000000000000L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x1L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-4, new long[]{ 0L, 0L, 0L, 0x0080000000000000L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x0000000000000000L, 0x0800000000000000L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x1L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0x0000000000000000L, 0x1000000000000000L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x1L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    // EXTREMAL_ORDERS[2] (q = 17)
    (q = 17)        populateExtremal(EXTREMAL_ORDERS[2], 17,            Ibz.fromMpLimbs(2, new long[]{ 0xf5f27a647b8578d4L, 0xb8746101369629b9L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0xf5f27a647b8578d4L, 0xb8746101369629b9L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0xfaf93d323dc2bc6aL, 0x5c3a30809b4b14dcL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(3, new long[]{ 0x95ad2ad56fa47d47L, 0xc89877e749be8a4bL, 0x0000000000000001L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(4, new long[]{ 0x3e355e2970603f47L, 0x78dd10ae2a1bd950L, 0L, 0x0280000000000000L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0xfaf93d323dc2bc6aL, 0x5c3a30809b4b14dcL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x11L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-2, new long[]{ 0xb19426e828ee3fe7L, 0x0d6de568af586d7aL }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0xf5f27a647b8578d4L, 0xb8746101369629b9L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(3, new long[]{ 0x95ad2ad56fa47d47L, 0xc89877e749be8a4bL, 0x0000000000000001L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x11L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    // EXTREMAL_ORDERS[3] (q = 37)
    (q = 37)        populateExtremal(EXTREMAL_ORDERS[3], 37,            Ibz.fromMpLimbs(2, new long[]{ 0x3c6fa8e67715e5e2L, 0x17949bec872b9078L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0x3c6fa8e67715e5e2L, 0x17949bec872b9078L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x1e37d4733b8af2f1L, 0x0bca4df64395c83cL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-2, new long[]{ 0xb034808274c8307aL, 0x09ab399ac43a4e8aL }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(4, new long[]{
                    0x3d25ca466bc9954fL, 0x04f5822946ed431bL,
                    0xeb3e45306eb3e453L, 0x0045306eb3e45306L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x1e37d4733b8af2f1L, 0x0bca4df64395c83cL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x4L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0xbd312454ca3a0e7fL, 0x002172f0cb4ce562L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0x3c6fa8e67715e5e2L, 0x17949bec872b9078L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-2, new long[]{ 0xb034808274c8307aL, 0x09ab399ac43a4e8aL }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x4L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    // EXTREMAL_ORDERS[4] (q = 41)
    (q = 41)        populateExtremal(EXTREMAL_ORDERS[4], 41,            Ibz.fromMpLimbs(2, new long[]{ 0xde33c5116deeafa2L, 0x2df94f97c89ec8ceL }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0xde33c5116deeafa2L, 0x2df94f97c89ec8ceL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x6f19e288b6f757d1L, 0x16fca7cbe44f6467L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0xd17aa943da6bdd36L, 0x44d44b0c564ce307L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-4, new long[]{
                    0xa0a2047cc4063a03L, 0x6cee07961df46dbcL,
                    0xc7ce0c7ce0c7ce0cL, 0x007ce0c7ce0c7ce0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x6f19e288b6f757d1L, 0x16fca7cbe44f6467L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x8L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-2, new long[]{ 0xd9f82148a1e2188fL, 0x00d6e1b21a072e79L }
    ),            Ibz.fromMpLimbs(2, new long[]{ 0xde33c5116deeafa2L, 0x2df94f97c89ec8ceL }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0xd17aa943da6bdd36L, 0x44d44b0c564ce307L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(-1, new long[]{ 0x8L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    // EXTREMAL_ORDERS[5] (q = 53)
    (q = 53)        populateExtremal(EXTREMAL_ORDERS[5], 53,            Ibz.fromMpLimbs(3, new long[]{ 0x380014f2025b96a4L, 0x7bbeab7f79584e7cL, 0x0000000000000001L }
    ),            Ibz.fromMpLimbs(3, new long[]{ 0x380014f2025b96a4L, 0x7bbeab7f79584e7cL, 0x0000000000000001L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x1c000a79012dcb52L, 0xbddf55bfbcac273eL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-3, new long[]{ 0x4ba119e7333973e3L, 0xdbd0ee6227026ebcL, 0x0000000000000007L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(4, new long[]{
                    0x09f01d923dd0ca33L, 0x83f7e395afe92f81L,
                    0xfffffffffffffffcL, 0x027fffffffffffffL }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x1c000a79012dcb52L, 0xbddf55bfbcac273eL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x35L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x87f571c0f93ceb73L, 0x12fab9cbcb3c667aL }
    ),            Ibz.fromMpLimbs(3, new long[]{ 0x380014f2025b96a4L, 0x7bbeab7f79584e7cL, 0x0000000000000001L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-3, new long[]{ 0x4ba119e7333973e3L, 0xdbd0ee6227026ebcL, 0x0000000000000007L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x35L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    // EXTREMAL_ORDERS[6] (q = 97)
    (q = 97)        populateExtremal(EXTREMAL_ORDERS[6], 97,            Ibz.fromMpLimbs(3, new long[]{ 0xe2b97b9e55af7ffaL, 0xc227f76b578ca7afL, 0x000000000000000fL }
    ),            Ibz.fromMpLimbs(3, new long[]{ 0xe2b97b9e55af7ffaL, 0xc227f76b578ca7afL, 0x000000000000000fL }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(3, new long[]{ 0xf15cbdcf2ad7bffdL, 0xe113fbb5abc653d7L, 0x0000000000000007L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-3, new long[]{ 0xa2ef1ce7f02b0d16L, 0x066759632c56054bL, 0x000000000000006fL }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(4, new long[]{
                    0x84ac06ea9d3bf0abL, 0xd021882bdde962e5L,
                    0xffffffffffffffe2L, 0x13ffffffffffffffL }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(3, new long[]{ 0xf15cbdcf2ad7bffdL, 0xe113fbb5abc653d7L, 0x0000000000000007L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x308L }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(2, new long[]{ 0x077013f15c4a1f37L, 0x9281da3156007183L }
    ),            Ibz.fromMpLimbs(3, new long[]{ 0xe2b97b9e55af7ffaL, 0xc227f76b578ca7afL, 0x000000000000000fL }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(-3, new long[]{ 0xa2ef1ce7f02b0d16L, 0x066759632c56054bL, 0x000000000000006fL }
    ),                Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(1, new long[]{ 0x308L }
    ),            Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ),            Ibz.fromMpLimbs(0, new long[]{ 0L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ),                Ibz.fromMpLimbs(1, new long[]{ 0x1L }
    ), Ibz.fromMpLimbs(0, new long[]{ 0L }
    ))
    }

}