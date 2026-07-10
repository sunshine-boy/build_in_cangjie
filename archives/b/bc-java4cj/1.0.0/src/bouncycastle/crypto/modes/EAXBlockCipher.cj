// EAXBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.EAXBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::macs::CMac
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class EAXBlockCipher {

    public func getAlgorithmName(): String {
    return cipher.getUnderlyingCipher().getAlgorithmName() + "/EAX"
    }

    public func getUnderlyingCipher(): BlockCipher {
    return cipher.getUnderlyingCipher()
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    var nonce: Array<Int8>
    var keyParam: CipherParameters
    if (params instanceof AEADParameters)        {
            AEADParameters param = (AEADParameters)params;

            nonce = param.getNonce();
            initialAssociatedText = param.getAssociatedText();
            macSize = getMacSize(param.getMacSize(), blockSize);
            keyParam = param.getKey() {
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV param = (ParametersWithIV)params;

            nonce = param.getIV();
            initialAssociatedText = null;
            macSize = getMacSize((mac.getMacSize() / 2) * 8, blockSize);
            keyParam = param.getParameters();
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to EAX");
        }
    // RFC 5116 sec. 2.1 requires every nonce passed to an AEAD encryption operation to be
    // distinct for a given key; reuse is catastrophic (here CTR keystream reuse plus a forgeable
    // OMAC). That standard places the obligation on the caller, so this guard enforces it
    // defensively, mirroring GCMBlockCipher / KGCMBlockCipher. A null key parameter (explicit
    // key re-use, supported by the underlying CMac) combined with a repeated nonce is also
    // caught. A fresh nonce or key, reset(), or init for decryption are all unaffected.
    ion to beorgeableorces itexplicit is alsoffected.        if (forEncryption && lastNonce != null && Arrays.areEqual(lastNonce, nonce))        {
            if (keyParam == null)
            {
                throw new IllegalArgumentException("cannot reuse nonce for EAX encryption");
            }
            if (keyParam instanceof KeyParameter
                && Arrays.areEqual(lastKey, ((KeyParameter)keyParam).getKey()))
            {
                throw new IllegalArgumentException("cannot reuse nonce for EAX encryption");
            }
        }
    lastNonce = nonce
    if (keyParam instanceof KeyParameter)        {
            lastKey = ((KeyParameter)keyParam).getKey() {
    }
    (if(bufBlock = new byte[forEncryption) { blockSize } else { (blockSize + macSize)] })
    let tag: Array<Int8> = Array<Int8>(blockSize)
    // Key reuse implemented in CBC mode of underlying CMac
    ying CMac        mac.init(keyParam)
    tag[blockSize - 1] = nTAG
    mac.update(tag, 0, blockSize)
    mac.update(nonce, 0, nonce.size)
    mac.doFinal(nonceMac, 0)
    // Same BlockCipher underlies this and the mac, so reuse last key on cipher
    on cipher        cipher.init(true, new ParametersWithIV(keyParam, nonceMac))
    reset()
    }

    public func initCipher() {
    if (cipherInitialized) {
        return
    }
    cipherInitialized = true
    mac.doFinal(associatedTextMac, 0)
    let tag: Array<Int8> = Array<Int8>(blockSize)
    tag[blockSize - 1] = cTAG
    mac.update(tag, 0, blockSize)
    }

    public func calculateMac() {
    let outC: Array<Int8> = Array<Int8>(blockSize)
    mac.doFinal(outC, 0)
    for (i in 0..macBlock.size) {
        macBlock[i] = (byte)(nonceMac[i] ^ associatedTextMac[i] ^ outC[i])
    }
    }

    public func reset() {
    reset(true)
    }

    public func processAADByte(in: Int8) {
    if (cipherInitialized)        {
            throw new IllegalStateException("AAD data cannot be added after encryption/decryption processing has begun.") {
    }
    mac.update(in)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    if (cipherInitialized)        {
            throw new IllegalStateException("AAD data cannot be added after encryption/decryption processing has begun.") {
    }
    mac.update(in, inOff, len)
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    initCipher()
    return process(in, out, outOff)
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    initCipher()
    if (in.size < (inOff + len))        {
            throw new DataLengthException("Input buffer too short") {
    }
    if (in == out && Arrays.segmentsOverlap(inOff, len, outOff, getUpdateOutputSize(len)))        {
            in = new byte[len];
            System.arraycopy(out, inOff, in, 0, len) {
        ;
            inOff = 0
    }
    let resultLen: Int64 = 0
    var i = 0
    while (i != len) {
        resultLen += process(in[inOff + i], out, outOff + resultLen)
        i++
    }
    return resultLen
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    initCipher()
    let extra: Int64 = bufOff
    let tmp: Array<Int8> = Array<Int8>(bufBlock.size)
    bufOff = 0
    if (forEncryption)        {
            if (out.size < (outOff + extra + macSize))
            {
                throw new OutputLengthException("Output buffer too short");
            }
            cipher.processBlock(bufBlock, 0, tmp, 0);

            Array::copyOf(tmp,  extra);

            mac.update(tmp, 0, extra);

            calculateMac();

            Array::copyOf(macBlock,  macSize);

            reset(false) {
        ;

            return extra + macSize
    }
    else        {
            if (extra < macSize)
            {
                throw new InvalidCipherTextException("data too short");
            }
            if (out.size < (outOff + extra - macSize))
            {
                throw new OutputLengthException("Output buffer too short");
            }
            if (extra > macSize)
            {
                mac.update(bufBlock, 0, extra - macSize);

                cipher.processBlock(bufBlock, 0, tmp, 0);

                Array::copyOf(tmp,  extra - macSize);
            }

            calculateMac();

            if (!verifyMac(bufBlock, extra - macSize))
            {
                throw new InvalidCipherTextException("mac check in EAX failed");
            }

            reset(false);

            return extra - macSize;
        }
    }

    public func getMac(): Array<Int8> {
    let mac: Array<Int8> = Array<Int8>(macSize)
    Array::copyOf(macBlock,  macSize)
    return mac
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + bufOff
    if (!forEncryption)        {
            if (totalData < macSize) {
        return 0;
            }
            totalData -= macSize
    }
    return totalData - totalData % blockSize
    }

    public func getOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + bufOff
    if (forEncryption) {
        return totalData + macSize
    }
    return (if(totalData < macSize) { 0 } else { totalData - macSize })
    }

    public func process(b: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    bufBlock[bufOff++] = b
    if (bufOff == bufBlock.size)        {
            if (out.size < (outOff + blockSize))
            {
                throw new OutputLengthException("Output buffer is too short");
            }
            // TODO Could move the processByte(s) calls to here
//            initCipher();

            int size;

            if (forEncryption)
            {
                size = cipher.processBlock(bufBlock, 0, out, outOff);

                mac.update(out, outOff, blockSize);
            }
            else
            {
                mac.update(bufBlock, 0, blockSize);

                size = cipher.processBlock(bufBlock, 0, out, outOff);
            }

            bufOff = 0;
            if (!forEncryption)
            {
                System.arraycopy(bufBlock, blockSize, bufBlock, 0, macSize) {
        ;
                bufOff = macSize;
            }

            return size
    }
    return 0
    }

    public func verifyMac(mac: Array<Int8>, off: Int64): Bool {
    let nonEqual: Int64 = 0
    for (i in 0..macSize) {
        nonEqual |= (macBlock[i] ^ mac[off + i])
    }
    return nonEqual == 0
    }

    static public func getMacSize(requestedMacBits: Int64, blockSize: Int64): Int64 {
    if (requestedMacBits < 32 || requestedMacBits > blockSize * 8 || 0 != (requestedMacBits & 7))        {
            throw new IllegalArgumentException("Invalid value for MAC size: " + requestedMacBits) {
    }
    return requestedMacBits >>> 3
    }

}