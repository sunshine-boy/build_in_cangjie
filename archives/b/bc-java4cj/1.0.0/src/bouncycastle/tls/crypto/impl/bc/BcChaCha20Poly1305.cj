// BcChaCha20Poly1305.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcChaCha20Poly1305
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::engines::ChaCha7539Engine
use bouncycastle::crypto::macs::Poly1305
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::TlsAEADCipherImpl
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::io

class BcChaCha20Poly1305 {

    public func doFinal(additionalData: Array<Int8>, input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    let additionalDataLength: Int64 = 0
    if (!Arrays.isNullOrEmpty(additionalData))        {
            additionalDataLength = additionalData.size;
            updateMAC(additionalData, 0, additionalData.size) {
    }
    if (isEncrypting)        {
            int ciphertextLength = inputLength;

            int outputLength = cipher.processBytes(input, inputOffset, inputLength, output, outputOffset);
            if (ciphertextLength != outputLength)
            {
                throw new IllegalStateException();
            }

            updateMAC(output, outputOffset, ciphertextLength);

            byte[] lengths = new byte[16];
            Pack.longToLittleEndian(additionalDataLength & 0xFFFFFFFFL, lengths, 0);
            Pack.longToLittleEndian(ciphertextLength & 0xFFFFFFFFL, lengths, 8);
            mac.update(lengths, 0, 16);

            mac.doFinal(output, outputOffset + ciphertextLength) {
        ;

            return ciphertextLength + 16
    }
    else        {
            int ciphertextLength = inputLength - 16;

            updateMAC(input, inputOffset, ciphertextLength);

            byte[] expectedMac = new byte[16];
            Pack.longToLittleEndian(additionalDataLength & 0xFFFFFFFFL, expectedMac, 0);
            Pack.longToLittleEndian(ciphertextLength & 0xFFFFFFFFL, expectedMac, 8);
            mac.update(expectedMac, 0, 16);
            mac.doFinal(expectedMac, 0);

            boolean badMac = !TlsUtils.constantTimeAreEqual(16, expectedMac, 0, input, inputOffset + ciphertextLength);
            if (badMac)
            {
                throw new TlsFatalAlert(AlertDescription.bad_record_mac);
            }

            int outputLength = cipher.processBytes(input, inputOffset, ciphertextLength, output, outputOffset);

            if (ciphertextLength != outputLength)
            {
                throw new IllegalStateException();
            }

            return ciphertextLength;
        }
    }

    public func getOutputSize(inputLength: Int64): Int64 {
    return (if(isEncrypting) { inputLength + 16 } else { inputLength - 16 })
    }

    public func init(nonce: Array<Int8>, macSize: Int64) {
    if (nonce == null || nonce.size != 12 || macSize != 16)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    cipher.init(isEncrypting, new ParametersWithIV(null, nonce))
    initMAC()
    }

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    let cipherKey: KeyParameter = KeyParameter(key, keyOff, keyLen)
    cipher.init(isEncrypting, new ParametersWithIV(cipherKey, ZEROES, 0, 12))
    }

    public func initMAC() {
    let firstBlock: Array<Int8> = Array<Int8>(64)
    cipher.processBytes(firstBlock, 0, 64, firstBlock, 0)
    mac.init(new KeyParameter(firstBlock, 0, 32))
    firstBlock.fill((byte)0)
    }

    public func updateMAC(buf: Array<Int8>, off: Int64, len: Int64) {
    mac.update(buf, off, len)
    let partial: Int64 = len % 16
    if (partial != 0)        {
            mac.update(ZEROES, 0, 16 - partial) {
    }
    }

}