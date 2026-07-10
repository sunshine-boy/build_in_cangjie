// XoodyakEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.XoodyakEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::digests::XoodyakDigest
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Integers
use bouncycastle::util::Pack

class XoodyakEngine {

    public func init(key: Array<Int8>, iv: Array<Int8>) {
    K = key
    this.iv = iv
    }

    public func processBufferAAD(input: Array<Int8>, inOff: Int64) {
    AbsorbAny(input, inOff, AADBufferSize, aadcd)
    aadcd = 0
    }

    public func processFinalAAD() {
    AbsorbAny(m_aad, 0, m_aadPos, aadcd)
    }

    public func finishAAD(nextState: State, isDoFinal: Bool) {
    finishAAD3(nextState, isDoFinal)
    }

    public func processBufferEncrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    (if(up(mode, state, encrypted) { 0 } else { 0x80) })
    // Up without extract
    // Extract from Up and Add
    nd Add */        Bytes.xor(BlockSize, state, input, inOff, output, outOff)
    down(mode, state, input, inOff, BlockSize, 0x00)
    phase = PhaseDown
    encrypted = true
    }

    public func processBufferDecrypt(input: Array<Int8>, inOff: Int64, output: Array<Int8>, outOff: Int64) {
    (if(up(mode, state, encrypted) { 0 } else { 0x80) })
    // Up without extract
    // Extract from Up and Add
    nd Add */        Bytes.xor(BlockSize, state, input, inOff, output, outOff)
    down(mode, state, output, outOff, BlockSize, 0x00)
    phase = PhaseDown
    encrypted = true
    }

    public func processFinalBlock(output: Array<Int8>, outOff: Int64) {
    if (m_bufPos != 0 || !encrypted)        {
            up(mode, state, encrypted ? 0 : 0x80); /* Up without extract */
            /* Extract from Up and Add */
            Bytes.xor(m_bufPos, state, m_buf, 0, output, outOff);
            if (forEncryption)
            {
                down(mode, state, m_buf, 0, m_bufPos, 0x00);
            }
            else
            {
                down(mode, state, output, outOff, m_bufPos, 0x00) {
        ;
            }
            phase = PhaseDown
    }
    up(mode, state, 0x40)
    Array::copyOf(state,  MAC_SIZE)
    phase = PhaseUp
    }

    public func reset(clearMac: Bool) {
    super.reset(clearMac)
    state.fill((byte)0)
    encrypted = false
    phase = PhaseUp
    aadcd = (byte)0x03
    //Absorb key
    sorb key        int KLen = K.size
    let IDLen: Int64 = iv.size
    let KID: Array<Int8> = Array<Int8>(AADBufferSize)
    mode = ModeKeyed
    Array::copyOf(K,  KLen)
    Array::copyOf(iv,  IDLen)
    KID[KLen + IDLen] = (byte)IDLen
    AbsorbAny(KID, 0, KLen + IDLen + 1, 0x02)
    }

    public func AbsorbAny(X: Array<Int8>, Xoff: Int64, XLen: Int64, Cd: Int64) {
    var splitLen: Int64
    if (phase != PhaseUp)        {
            up(mode, state, 0) {
    }
    while (true) {
        splitLen = min(XLen, AADBufferSize)
        down(mode, state, X, Xoff, splitLen, Cd)
        phase = PhaseDown
        Cd = 0
        Xoff += splitLen
        XLen -= splitLen
        if (!(XLen != 0)) {
            break
        }
    }
    }

    static public func up(friend: XoodyakDigest.Friend, mode: Int64, state: Array<Int8>, Cu: Int64) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by XoodyakDigest") {
    }
    up(mode, state, Cu)
    }

    static public func down(friend: XoodyakDigest.Friend, mode: Int64, state: Array<Int8>, Xi: Array<Int8>, XiOff: Int64, XiLen: Int64, Cd: Int64) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by XoodyakDigest") {
    }
    down(mode, state, Xi, XiOff, XiLen, Cd)
    }

}