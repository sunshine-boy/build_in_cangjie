// CCMBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.CCMBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::macs::CBCBlockCipherMac
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use std::io

class CCMBlockCipher {

    static public func newInstance(cipher: BlockCipher): CCMModeCipher {
    return CCMBlockCipher(cipher)
    }

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    var cipherParameters: CipherParameters
    var newNonce: Array<Int8>
    if (params instanceof AEADParameters)        {
            AEADParameters param = (AEADParameters)params;

            newNonce = param.getNonce();
            initialAssociatedText = param.getAssociatedText();
            macSize = getMacSize(param.getMacSize());
            cipherParameters = param.getKey() {
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV param = (ParametersWithIV)params;

            newNonce = param.getIV();
            initialAssociatedText = null;
            macSize = getMacSize(64);
            cipherParameters = param.getParameters();
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to CCM: " + params.type.getName());
        }
    // RFC 5116 sec. 2.1 requires every nonce passed to an AEAD encryption operation to be
    // distinct for a given key; sec. 5.3.1 notes CCM nonce reuse "undermines the security for
    // the messages processed" (here CTR keystream reuse plus a forgeable CBC-MAC; see also NIST
    // SP 800-38C / RFC 3610). That obligation is the caller's, so this guard enforces it
    // defensively, mirroring GCMBlockCipher. A null key parameter (explicit key re-use) with a
    // repeated nonce is also caught. A fresh nonce or key, reset(), or init for decryption are
    // all unaffected.
    ion to berity forlso NISTorces it) with ation areffected.        if (forEncryption && nonce != null && Arrays.areEqual(nonce, newNonce))        {
            if (cipherParameters == null)
            {
                throw new IllegalArgumentException("cannot reuse nonce for CCM encryption");
            }
            if (cipherParameters instanceof KeyParameter
                && Arrays.areEqual(lastKey, ((KeyParameter)cipherParameters).getKey()))
            {
                throw new IllegalArgumentException("cannot reuse nonce for CCM encryption");
            }
        }
    // NOTE: Very basic support for key re-use, but no performance gain from it
    nonce = newNonce;n from it        if (cipherParameters != null)        {
            keyParam = cipherParameters;
            if (cipherParameters instanceof KeyParameter)
            {
                lastKey = ((KeyParameter)cipherParameters).getKey();
            }
        }
    if (nonce == null || nonce.size < 7 || nonce.size > 13)        {
            throw new IllegalArgumentException("nonce must have length from 7 to 13 octets") {
    }
    reset()
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/CCM"
    }

    public func processAADByte(in: Int8) {
    associatedText.write(in)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    // TODO: Process AAD online
    D online        associatedText.write(in, inOff, len)
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    data.write(in)
    return 0
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, inLen: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (in.size < (inOff + inLen))        {
            throw new DataLengthException("Input buffer too short") {
    }
    data.write(in, inOff, inLen)
    return 0
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let len: Int64 = processPacket(data.getBuffer(), 0, data.size, out, outOff)
    reset()
    return len
    }

    public func reset() {
    cipher.reset()
    associatedText.reset()
    data.reset()
    }

    public func getMac(): Array<Int8> {
    let mac: Array<Int8> = Array<Int8>(macSize)
    Array::copyOf(macBlock,  mac.size)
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

    public func processPacket(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    var output: Array<Int8>
    if (forEncryption) {
        output = new byte[inLen + macSize]
    }
    else        {
            if (inLen < macSize)
            {
                throw new InvalidCipherTextException("data too short");
            }
            output = new byte[inLen - macSize];
        }
    processPacket(in, inOff, inLen, output, 0)
    return output
    }

    public func calculateMac(data: Array<Int8>, dataOff: Int64, dataLen: Int64, macBlock: Array<Int8>): Int64 {
    let cMac: Mac = CBCBlockCipherMac(cipher, macSize * 8)
    cMac.init(keyParam)
    //
    //
    // build b0
    //
    build b0      //        byte[] b0 = new byte[16]
    if (hasAssociatedText()) {
        b0[0] |= 0x40
    }
    b0[0] |= (((cMac.getMacSize() - 2) / 2) & 0x7) << 3
    b0[0] |= ((15 - nonce.size) - 1) & 0x7
    Array::copyOf(nonce,  nonce.size)
    let q: Int64 = dataLen
    let count: Int64 = 1
    while (q > 0)        {
            b0[b0.size - count] = (byte)(q & 0xff) {
        q >>>= 8
        count++
    }
    cMac.update(b0, 0, b0.size)
    //
    //
    // process associated text
    //
    ted text      //        if (hasAssociatedText())        {
            int extra;

            int textLength = getAssociatedTextLength();
            if (textLength < ((1 << 16) - (1 << 8)))
            {
                cMac.update((byte)(textLength >> 8));
                cMac.update((byte)textLength);

                extra = 2;
            }
            else // can't go any higher than 2^32
            {
                cMac.update((byte)0xff);
                cMac.update((byte)0xfe);
                cMac.update((byte)(textLength >> 24));
                cMac.update((byte)(textLength >> 16));
                cMac.update((byte)(textLength >> 8));
                cMac.update((byte)textLength);

                extra = 6;
            }

            if (initialAssociatedText != null)
            {
                cMac.update(initialAssociatedText, 0, initialAssociatedText.size);
            }
            if (associatedText.size > 0)
            {
                cMac.update(associatedText.getBuffer(), 0, associatedText.size);
            }

            extra = (extra + textLength) % 16;
            if (extra != 0)
            {
                for (int i = extra; i != 16; i++)
                {
                    cMac.update((byte)0x00);
                }
            }
        }

        //
        // add the text
        //
        cMac.update(data, dataOff, dataLen);

        return cMac.doFinal(macBlock, 0)
    }

    static public func getMacSize(requestedMacBits: Int64): Int64 {
    if (requestedMacBits < 32 || requestedMacBits > 128 || 0 != (requestedMacBits & 15))        {
            throw new IllegalArgumentException("tag length in octets must be one of {4,6,8,10,12,14,16}") {
    }
    return requestedMacBits >>> 3
    }

    public func getAssociatedTextLength(): Int64 {
    return (if(associatedText.size + ((initialAssociatedText == null)) { 0 } else { initialAssociatedText.size) })
    }

    public func hasAssociatedText(): Bool {
    return getAssociatedTextLength() > 0
    }

}