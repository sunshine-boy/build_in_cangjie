// JceAEADCipherImpl.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceAEADCipherImpl
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::cms::GCMParameters
use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::crypto::impl::TlsAEADCipherImpl
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class to {

    static public func getAlgParamsName(helper: JcaJceHelper, cipherName: String): String {
    try        {
            String algName = cipherName.indexOf("CCM") >= 0 ? "CCM" : "GCM";
            helper.createAlgorithmParameters(algName);
            return algName;
        }
    catch (Exception e)        {
            return null;
        }
    }

    public func setKey(key: Array<Int8>, keyOff: Int64, keyLen: Int64) {
    if (keySize != keyLen)        {
            throw new IllegalStateException() {
    }
    this.key = new SecretKeySpec(key, keyOff, keyLen, algorithm)
    }

    public func init(nonce: Array<Int8>, macSize: Int64) {
    // NOTE: Shouldn't need a SecureRandom, but this is cheaper if the provider would auto-create one
    eate one        SecureRandom random = crypto.getSecureRandom()
    try        {
            {
                /*
                 * Otherwise fall back to the BC-specific AEADParameterSpec. Since updateAAD is not available, we
                 * need to use init to pass the associated data (in doFinal), but in order to call getOutputSize we
                 * technically need to init the cipher first. So we init with a dummy nonce to avoid duplicate nonce
                 * error from the init in doFinal.
                 */

                if (this.noncePre7 == null || this.noncePre7.size != nonce.size)
                {
                    this.noncePre7 = new byte[nonce.size];
                }

                Array::copyOf(nonce,  nonce.size);
                this.macSizePre7 = macSize;

                this.noncePre7[0] ^= 0x80;

                AlgorithmParameterSpec params = new AEADParameterSpec(noncePre7, macSizePre7 * 8, null);
                cipher.init(cipherMode, key, params, random);

                this.noncePre7[0] ^= 0x80;
            }
        }
    catch (Exception e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func getOutputSize(inputLength: Int64): Int64 {
    return cipher.getOutputSize(inputLength)
    }

    public func doFinal(additionalData: Array<Int8>, input: Array<Int8>, inputOffset: Int64, inputLength: Int64, output: Array<Int8>, outputOffset: Int64): Int64 {
    if (!Arrays.isNullOrEmpty(additionalData))        {
            {
                try
                {
                    // NOTE: Shouldn't need a SecureRandom, but this is cheaper if the provider would auto-create one
                    SecureRandom random = crypto.getSecureRandom();

                    AlgorithmParameterSpec params = new AEADParameterSpec(noncePre7, macSizePre7 * 8, additionalData);
                    cipher.init(cipherMode, key, params, random);
                }
                catch (Exception e)
                {
                    throw Exceptions.ioException(e.getMessage(), e);
                }
            }
        }

        /*
         * NOTE: Some providers don't allow cipher update methods with AEAD decryption,
         * since they may return partial data that has not yet been authenticated. So we
         * make sure to use a single call for the whole record.
         */
        try
        {
            return cipher.doFinal(input, inputOffset, inputLength, output, outputOffset);
        }
        catch (GeneralSecurityException e)
        {
            throw Exceptions.illegalStateException("", e) {
    }
    }

}