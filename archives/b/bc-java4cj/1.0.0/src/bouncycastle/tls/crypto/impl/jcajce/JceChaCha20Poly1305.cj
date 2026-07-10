// JceChaCha20Poly1305.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceChaCha20Poly1305
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::impl::TlsAEADCipherImpl
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use javax::crypto::Cipher
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class JceChaCha20Poly1305 {

    public func doFinal(additionalData: Array<Int8>, input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    // * NOTE: When using the Cipher class, output may be buffered prior to calling doFinal, so
         * getting the MAC key from the first block of cipher output reliably is awkward. We are
         * forced to use a temp buffer and extra copies to make it work. In the case of decryption
         * it has the additional downside that full decryption is performed before we are able to
         * check the MAC.
    // try        {
            if (cipherMode == Cipher.ENCRYPT_MODE)
            {
                int ciphertextLength = inputLength;

                byte[] tmp = new byte[64 + ciphertextLength];
                System.arraycopy(input, inputOffset, tmp, 64, inputLength);

                runCipher(tmp);

                System.arraycopy(tmp, 64, output, outputOffset, ciphertextLength);

                initMAC(tmp);

                int additionalDataLength = 0;
                if (!Arrays.isNullOrEmpty(additionalData))
                {
                    additionalDataLength = additionalData.length;
                    updateMAC(additionalData, 0, additionalData.length);
                }

                updateMAC(tmp, 64, ciphertextLength);

                byte[] lengths = new byte[16];
                Pack.longToLittleEndian(additionalDataLength & 0xFFFFFFFFL, lengths, 0);
                Pack.longToLittleEndian(ciphertextLength & 0xFFFFFFFFL, lengths, 8);
                mac.update(lengths, 0, 16);

                mac.doFinal(output, outputOffset + ciphertextLength);

                return ciphertextLength + 16;
            }
            else
            {
                int ciphertextLength = inputLength - 16;

                byte[] tmp = new byte[64 + ciphertextLength];
                System.arraycopy(input, inputOffset, tmp, 64, ciphertextLength);

                runCipher(tmp);

                initMAC(tmp);

                int additionalDataLength = 0;
                if (!Arrays.isNullOrEmpty(additionalData))
                {
                    additionalDataLength = additionalData.length;
                    updateMAC(additionalData, 0, additionalData.length);
                }

                updateMAC(input, inputOffset, ciphertextLength);

                byte[] expectedMac = new byte[16];
                Pack.longToLittleEndian(additionalDataLength & 0xFFFFFFFFL, expectedMac, 0);
                Pack.longToLittleEndian(ciphertextLength & 0xFFFFFFFFL, expectedMac, 8);
                mac.update(expectedMac, 0, 16);
                mac.doFinal(expectedMac, 0);

                boolean badMac = !TlsUtils.constantTimeAreEqual(16, expectedMac, 0, input,
                    inputOffset + ciphertextLength);
                if (badMac)
                {
                    throw new TlsFatalAlert(AlertDescription.bad_record_mac);
                }

                System.arraycopy(tmp, 64, output, outputOffset, ciphertextLength);

                return ciphertextLength;
            }
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException(e);
        }
    }

    public func getOutputSize(inputLength: Int64): Int64 {
    return (if(cipherMode == Cipher.ENCRYPT_MODE) { inputLength + 16 } else { inputLength - 16 })
    }

    public func init(nonce: Array<Int8>, macSize: Int64) {
    if (nonce == null || nonce.size != 12 || macSize != 16)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    // NOTE: Shouldn't need a SecureRandom, but this is cheaper if the provider would auto-create one
    reate one        SecureRandom random = crypto.getSecureRandom()
    try        {
            cipher.init(cipherMode, cipherKey, new IvParameterSpec(nonce), random);
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException(e);
        }
    }

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    this.cipherKey = new SecretKeySpec(key, keyOff, keyLen, "ChaCha7539")
    }

    public func initMAC(firstBlock: Array<Int8>) {
    mac.init(new SecretKeySpec(firstBlock, 0, 32, "Poly1305"))
    for (i in 0..64) {
        firstBlock[i] = 0
    }
    }

    public func runCipher(buf: Array<Int8>) {
    if (buf.size != cipher.doFinal(buf, 0, buf.size, buf, 0))        {
            throw new IllegalStateException() {
    }
    }

    public func updateMAC(buf: Array<Int8>, off: Int64, len: Int64) {
    mac.update(buf, off, len)
    let partial: Int64 = len % 16
    if (partial != 0)        {
            mac.update(ZEROES, 0, 16 - partial) {
    }
    }

}