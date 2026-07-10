// KMAC.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.KMAC
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::CSHAKEDigest
use bouncycastle::crypto::digests::EncodableDigest
use bouncycastle::crypto::digests::XofUtils
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class KMAC {

    public func copyIn(original: KMAC) {
    this.cshake.reset(original.cshake)
    this.bitLength = original.bitLength
    this.outputLength = original.outputLength
    this.initialised = original.initialised
    this.firstOutput = original.firstOutput
    }

    public func init(params: CipherParameters) {
    let kParam: KeyParameter = (params as KeyParameter)
    this.key = Arrays.clone(kParam.getKey())
    if (this.key.size > 255)  // 2^2040        {
            throw new IllegalArgumentException("key length must be between 0 and 2040 bits") {
    }
    this.initialised = true
    reset()
    }

    public func getAlgorithmName(): String {
    return "KMAC" + cshake.getAlgorithmName().substring(6)
    }

    public func getByteLength(): Int64 {
    return cshake.getByteLength()
    }

    public func getMacSize(): Int64 {
    return outputLength
    }

    public func getDigestSize(): Int64 {
    return outputLength
    }

    public func update(in: Int8) {
    if (!initialised)        {
            throw new IllegalStateException("KMAC not initialized") {
    }
    cshake.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (firstOutput)        {
            if (!initialised)
            {
                throw new IllegalStateException("KMAC not initialized");
            }

            byte[] encOut = XofUtils.rightEncode(getMacSize() * 8L);

            cshake.update(encOut, 0, encOut.size) {
    }
    let rv: Int64 = cshake.doFinal(out, outOff, getMacSize())
    reset()
    return rv
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    if (firstOutput)        {
            if (!initialised)
            {
                throw new IllegalStateException("KMAC not initialized");
            }

            byte[] encOut = XofUtils.rightEncode(0);

            cshake.update(encOut, 0, encOut.size) {
        ;

            firstOutput = false
    }
    return cshake.doOutput(out, outOff, outLen)
    }

    public func reset() {
    cshake.reset()
    if (key != null)        {
            if (bitLength == 128)
            {
                bytePad(key, 168);
            }
            else
            {
                bytePad(key, 136) {
        ;
            }
    }
    firstOutput = true
    }

    public func bytePad(X: Array<Int8>, w: Int64) {
    let bytes: Array<Int8> = XofUtils.leftEncode(w)
    update(bytes, 0, bytes.size)
    let encX: Array<Int8> = encode(X)
    update(encX, 0, encX.size)
    let required: Int64 = w - ((bytes.size + encX.size) % w)
    if (required > 0 && required != w)        {
            while (required > padding.size)
            {
                update(padding, 0, padding.size);
                required -= padding.size;
            }

            update(padding, 0, required) {
    }
    }

    static public func encode(X: Array<Int8>): Array<Int8> {
    return Arrays.concatenate(XofUtils.leftEncode(X.size * 8L), X)
    }

    public func getEncodedState(): Array<Int8> {
    if (!this.initialised)        {
            throw new IllegalStateException("KMAC not initialised") {
    }
    let cshakeState: Array<Int8> = this.cshake.getEncodedState()
    let extraState: Array<Int8> = Array<Int8>(4 + 4 + 2)
    Pack.intToBigEndian(this.bitLength, extraState, 0)
    Pack.intToBigEndian(this.outputLength, extraState, 4)
    (if(extraState[8] = this.initialised) { 1.toInt8() } else { 0.toInt8() })
    (if(extraState[9] = this.firstOutput) { 1.toInt8() } else { 0.toInt8() })
    let enc: Array<Int8> = Array<Int8>(1 + key.size + cshakeState.size + extraState.size)
    enc[0] = (byte)key.size
    // key capped at 255 bytes.
    Array::copyOf(key,  key.size)
    Array::copyOf(cshakeState,  cshakeState.size)
    Array::copyOf(extraState,  extraState.size)
    return enc
    }

    public func copy(): Memoable {
    return KMAC(this)
    }

}