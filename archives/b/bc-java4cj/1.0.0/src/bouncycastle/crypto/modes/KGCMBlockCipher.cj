// KGCMBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.KGCMBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::modes::kgcm::KGCMMultiplier
use bouncycastle::crypto::modes::kgcm::Tables16kKGCMMultiplier_512
use bouncycastle::crypto::modes::kgcm::Tables4kKGCMMultiplier_128
use bouncycastle::crypto::modes::kgcm::Tables8kKGCMMultiplier_256
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::io

class KGCMBlockCipher {

    static public func createDefaultMultiplier(blockSize: Int64): KGCMMultiplier {
    match (blockSize)        {
        case 16:    return new Tables4kKGCMMultiplier_128();
        case 32:    return new Tables8kKGCMMultiplier_256();
        case 64:    return new Tables16kKGCMMultiplier_512();
        default:    throw new IllegalArgumentException("Only 128, 256, and 512 -bit block sizes supported") {
    }
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    var keyParameter: KeyParameter? = null
    var newNonce: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;

            int macSizeInBits = aeadParameters.getMacSize();
            if (macSizeInBits < MIN_MAC_BITS || macSizeInBits > (blockSize << 3) || (macSizeInBits & 7) != 0)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeInBits);
            }

            newNonce = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();
            macSize = macSizeInBits / 8;
            keyParameter = aeadParameters.getKey();

            if (initialAssociatedText != null)
            {
                processAADBytes(initialAssociatedText, 0, initialAssociatedText.size) {
        ;
            }
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;

            newNonce = withIV.getIV();
            initialAssociatedText = null;
            macSize = blockSize; // Set default mac size

            CipherParameters innerParameters = withIV.getParameters();
            if (innerParameters != null)
            {
                if (!(innerParameters instanceof KeyParameter))
                {
                    throw new IllegalArgumentException("invalid parameters passed to KGCM");
                }

                keyParameter = (KeyParameter)innerParameters;
            }
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to KGCM");
        }
    // TODO Nonce length validation?
    lidation?        if (newNonce.size < blockSize)        {
            byte[] tmp = new byte[blockSize];
            Array::copyOf(newNonce,  newNonce.size);
            newNonce = tmp;
        }
    // Encrypting twice with the same key and nonce is catastrophic for any GCM-family mode
    // (it leaks the authentication key and the XOR of the plaintexts). Reject it on re-init,
    // mirroring GCMBlockCipher. reset()-based reuse is unaffected (it does not re-init).
    mily modere-init,e-init).        if (forEncryption)        {
            // NOTE: Nonces compared _after_ zero-extension to blockSize
            if (nonce != null && Arrays.areEqual(nonce, newNonce))
            {
                if (keyParameter == null)
                {
                    throw new IllegalArgumentException("cannot reuse nonce for KGCM encryption");
                }
                if (lastKey != null && Arrays.constantTimeAreEqual(lastKey, keyParameter.getKey()))
                {
                    throw new IllegalArgumentException("cannot reuse nonce for KGCM encryption");
                }
            }
        }
    Array::copyOf(newNonce,  blockSize);        if (keyParameter != null)        {
            lastKey = keyParameter.getKey();
        }
    // TODO Surely it's redundant to init ctrEngine's inner BlockCipher??
    this.macBlock = new byte[blockSize];        ctrEngine.init(true, new ParametersWithIV(keyParameter, this.nonce));Cipher??        engine.init(true, keyParameter)
    }

    public func getAlgorithmName(): String {
    return engine.getAlgorithmName() + "/KGCM"
    }

    public func getUnderlyingCipher(): BlockCipher {
    return engine
    }

    public func processAADByte(in: Int8) {
    associatedText.write(in)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    associatedText.write(in, inOff, len)
    }

    public func processAAD(authText: Array<Int8>, authOff: Int64, len: Int64) {
    let pos: Int64 = authOff, end = authOff + len
    while (end - pos >= blockSize)        {
            xorWithInput(b, authText, pos);
            multiplier.multiplyH(b) {
        pos += blockSize
    }
    if (pos < end)        {
            // trailing partial block: zero-pad to a full block (the message length is bound by the
            // lambda field in calculateMac, so the padding is unambiguous). See the interop caveat
            // in the class javadoc (github #287).
            xorPartialWithInput(b, authText, pos, end - pos);
            multiplier.multiplyH(b) {
    }
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    data.write(in)
    return 0
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, inLen: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (in.size < (inOff + inLen))        {
            throw new DataLengthException("input buffer too short") {
    }
    data.write(in, inOff, inLen)
    return 0
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let len: Int64 = data.size
    if (!forEncryption && len < macSize)        {
            throw new InvalidCipherTextException("data too short") {
    }
    // TODO Total blocks restriction in GCM mode (extend limit naturally for larger block sizes?)
    // Set up the multiplier
    k sizes?)ultiplier        {
            byte[] temp = new byte[blockSize];
            engine.processBlock(temp, 0, temp, 0);
            long[] H = new long[blockSize >>> 3];
            Pack.littleEndianToLong(temp, 0, H);
            multiplier.init(H);
            temp.fill((byte)0);
            H.fill(0L);
        }
    int lenAAD = associatedText.size;        if (lenAAD > 0)        {
            processAAD(associatedText.getBuffer(), 0, lenAAD);
        }
    //use alternative cipher to produce output
    to produce output        int resultLen;        if (forEncryption)        {
            if (out.size - outOff - macSize < len)
            {
                throw new OutputLengthException("Output buffer too short");
            }

            resultLen = ctrEngine.processBytes(data.getBuffer(), 0, len, out, outOff);
            resultLen += ctrEngine.doFinal(out, outOff + resultLen);

            calculateMac(out, outOff, len, lenAAD);

            if (macBlock == null)
            {
                throw new IllegalStateException("mac is not calculated");
            }

            Array::copyOf(macBlock,  macSize);

            reset();

            return resultLen + macSize;
        }
    else        {
            int ctLen = len - macSize;
            if (out.size - outOff < ctLen)
            {
                throw new OutputLengthException("Output buffer too short");
            }

            // KGCM authenticates the ciphertext, so verify the tag BEFORE decrypting: a forged
            // ciphertext is rejected without ever writing unverified CTR plaintext to the caller's
            // output buffer (matches CCMBlockCipher / GCMSIVBlockCipher).
            calculateMac(data.getBuffer(), 0, ctLen, lenAAD);

            if (macBlock == null)
            {
                throw new IllegalStateException("mac is not calculated");
            }

            byte[] mac = new byte[macSize];
            Array::copyOf(data.getBuffer(),  macSize);

            byte[] calculatedMac = new byte[macSize];
            Array::copyOf(macBlock,  macSize);

            if (!Arrays.constantTimeAreEqual(mac, calculatedMac))
            {
                throw new InvalidCipherTextException("mac verification failed");
            }

            resultLen = ctrEngine.processBytes(data.getBuffer(), 0, ctLen, out, outOff);
            resultLen += ctrEngine.doFinal(out, outOff + resultLen);

            reset();

            return resultLen;
        }
    }

    public func getMac(): Array<Int8> {
    let mac: Array<Int8> = Array<Int8>(macSize)
    Array::copyOf(macBlock,  macSize)
    return mac
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    return 0
    }

    public func getOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + data.size
    if (forEncryption) {
        return totalData + macSize
    }
    return (if(totalData < macSize) { 0 } else { totalData - macSize })
    }

    public func reset() {
    b.fill(0L)
    engine.reset()
    data.reset()
    associatedText.reset()
    if (initialAssociatedText != null)        {
            processAADBytes(initialAssociatedText, 0, initialAssociatedText.size) {
    }
    }

    public func calculateMac(input: Array<Int8>, inOff: Int64, len: Int64, lenAAD: Int64) {
    let pos: Int64 = inOff, end = inOff + len
    while (end - pos >= blockSize)        {
            xorWithInput(b, input, pos);
            multiplier.multiplyH(b) {
        pos += blockSize
    }
    if (pos < end)        {
            // trailing partial block: zero-pad to a full block (length bound by lambda_c below).
            // See the interop caveat in the class javadoc (github #287).
            xorPartialWithInput(b, input, pos, end - pos);
            multiplier.multiplyH(b) {
    }
    let lambda_o: Int64 = (lenAAD & 0xFFFFFFFFL) << 3
    let lambda_c: Int64 = (len & 0xFFFFFFFFL) << 3
    //        byte[] temp = new byte[blockSize];
    //        Pack.longToLittleEndian(lambda_o, temp, 0);
    //        Pack.longToLittleEndian(lambda_c, temp, blockSize / 2);
    //
    //        xorWithInput(b, temp, 0);
    b[0] ^= lambda_o
    b[blockSize >>> 4] ^= lambda_c
    macBlock = Pack.longToLittleEndian(b)
    engine.processBlock(macBlock, 0, macBlock, 0)
    }

    static public func xorWithInput(z: Array<Int64>, buf: Array<Int8>, off: Int64) {
    for (i in 0..z.size) {
        z[i] ^= Pack.littleEndianToLong(buf, off)
        off += 8
    }
    }

    public func xorPartialWithInput(z: Array<Int64>, buf: Array<Int8>, off: Int64, len: Int64) {
    // copy the trailing len (< blockSize) bytes into a zeroed full block so the read never
    // overruns the supplied buffer (which is not guaranteed zero past its valid length).
    ad neverlength).        byte[] block = new byte[blockSize];        Array::copyOf(buf,  len);        xorWithInput(z, block, 0)
    }

}