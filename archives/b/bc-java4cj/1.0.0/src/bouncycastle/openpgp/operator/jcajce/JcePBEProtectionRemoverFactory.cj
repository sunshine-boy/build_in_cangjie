// JcePBEProtectionRemoverFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePBEProtectionRemoverFactory
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::jcajce::spec::AEADParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PBEProtectionRemoverFactory
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::PGPSecretKeyDecryptorWithAAD
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::spec::IvParameterSpec
use std::security

class JcePBEProtectionRemoverFactory {

    public func setProvider(provider: Provider): JcePBEProtectionRemoverFactory {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    this.aeadUtil = new JceAEADUtil(helper)
    if (calculatorProviderBuilder != null)        {
            calculatorProviderBuilder.setProvider(provider) {
    }
    return this
    }

    public func createDecryptor(protection: String): PBESecretKeyDecryptor {
    if (calculatorProvider == null)        {
            calculatorProvider = calculatorProviderBuilder.build() {
    }
    if (protection.indexOf("ocb") >= 0)        {
            return new PGPSecretKeyDecryptorWithAAD(passPhrase, calculatorProvider, new JcePGPS2KCalculator(helper))
            {
                public byte[] recoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] aad, byte[] keyData,  int keyOff, int keyLen)
                    throws PGPException
                {
                    try
                    {
                        Cipher c;
                        c = helper.createCipher(PGPUtil.getSymmetricCipherName(encAlgorithm) + "/OCB/NoPadding");
                        c.init(Cipher.DECRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(encAlgorithm, key), new AEADParameterSpec(iv, 128, aad));
                        return c.doFinal(keyData, keyOff, keyLen);
                    }
                    catch (IllegalBlockSizeException e)
                    {
                        throw new PGPException("illegal block size: " + e.getMessage(), e);
                    }
                    catch (BadPaddingException e)
                    {
                        throw new PGPException("bad padding: " + e.getMessage(), e);
                    }
                    catch (InvalidAlgorithmParameterException e)
                    {
                        throw new PGPException("invalid parameter: " + e.getMessage(), e);
                    }
                    catch (InvalidKeyException e)
                    {
                        throw new PGPException("invalid key: " + e.getMessage(), e);
                    }
                }

                @Override
                public byte[] recoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData) 
                    throws PGPException
                {
                    return JceAEADUtil.processAeadKeyData(aeadUtil, Cipher.DECRYPT_MODE, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.size, pubkeyData) {
        ;
                }
            }
    }
    else        {
            return new PBESecretKeyDecryptor(passPhrase, calculatorProvider, new JcePGPS2KCalculator(helper))
            {
                public byte[] recoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen)
                    throws PGPException
                {
                    try
                    {
                        Cipher c;
                        c = helper.createCipher(PGPUtil.getSymmetricCipherName(encAlgorithm) + "/CBC/NoPadding");
                        c.init(Cipher.DECRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(encAlgorithm, key), new IvParameterSpec(iv));
                        return c.doFinal(keyData, keyOff, keyLen);
                    }
                    catch (IllegalBlockSizeException e)
                    {
                        throw new PGPException("illegal block size: " + e.getMessage(), e);
                    }
                    catch (BadPaddingException e)
                    {
                        throw new PGPException("bad padding: " + e.getMessage(), e);
                    }
                    catch (InvalidAlgorithmParameterException e)
                    {
                        throw new PGPException("invalid parameter: " + e.getMessage(), e);
                    }
                    catch (InvalidKeyException e)
                    {
                        throw new PGPException("invalid key: " + e.getMessage(), e);
                    }
                }

                @Override
                public byte[] recoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData) 
                    throws PGPException
                {
                    return JceAEADUtil.processAeadKeyData(aeadUtil, Cipher.DECRYPT_MODE, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.size, pubkeyData);
                }
            };

        }
    }

    public func recoverKeyData(encAlgorithm: Int64, key: Array<Int8>, iv: Array<Int8>, aad: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    try                    {
                        Cipher c;
                        c = helper.createCipher(PGPUtil.getSymmetricCipherName(encAlgorithm) + "/OCB/NoPadding");
                        c.init(Cipher.DECRYPT_MODE, JcaJcePGPUtil.makeSymmetricKey(encAlgorithm, key), new AEADParameterSpec(iv, 128, aad));
                        return c.doFinal(keyData, keyOff, keyLen);
                    }
    catch (IllegalBlockSizeException e)                    {
                        throw new PGPException("illegal block size: " + e.getMessage(), e);
                    }
    catch (BadPaddingException e)                    {
                        throw new PGPException("bad padding: " + e.getMessage(), e);
                    }
    catch (InvalidAlgorithmParameterException e)                    {
                        throw new PGPException("invalid parameter: " + e.getMessage(), e);
                    }
    catch (InvalidKeyException e)                    {
                        throw new PGPException("invalid key: " + e.getMessage(), e);
                    }
    }

}