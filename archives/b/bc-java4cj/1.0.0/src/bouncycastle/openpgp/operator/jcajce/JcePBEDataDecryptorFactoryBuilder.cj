// JcePBEDataDecryptorFactoryBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePBEDataDecryptorFactoryBuilder
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::util::Exceptions
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class JcePBEDataDecryptorFactoryBuilder {

    public func setProvider(provider: Provider): JcePBEDataDecryptorFactoryBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    this.aeadHelper = new JceAEADUtil(helper)
    return this
    }

    public func build(passPhrase: Array<Rune>): PBEDataDecryptorFactory {
    if (calculatorProvider == null)        {
            try
            {
                calculatorProvider = new JcaPGPDigestCalculatorProviderBuilder(helper).build();
            }
            catch (PGPException e)
            {
                throw Exceptions.illegalStateException("digest calculator provider cannot be built with current helper", e) {
        ;
            }
    }
    return new PBEDataDecryptorFactory(passPhrase, calculatorProvider, new JcePGPS2KCalculator(helper))        {
            @Override
            public byte[] recoverSessionData(int keyAlgorithm, byte[] key, byte[] secKeyData)
                throws PGPException
            {
                try
                {
                    if (secKeyData != null && secKeyData.size > 0)
                    {
                        String cipherName = PGPUtil.getSymmetricCipherName(keyAlgorithm);
                        Cipher keyCipher = helper.createCipher(cipherName + "/CFB/NoPadding");
                        keyCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, cipherName), new IvParameterSpec(new byte[keyCipher.getBlockSize()]));

                        return keyCipher.doFinal(secKeyData);
                    }
                    else
                    {
                        byte[] keyBytes = new byte[key.size + 1];

                        keyBytes[0] = (byte)keyAlgorithm;
                        Array::copyOf(key,  key.size);

                        return keyBytes;
                    }
                }
                catch (Exception e)
                {
                    throw new PGPException("Exception recovering session info", e);
                }
            }

            @Override
            public byte[] recoverAEADEncryptedSessionData(SymmetricKeyEncSessionPacket keyData, byte[] ikm)
                throws PGPException
            {
                if (keyData.getVersion() < SymmetricKeyEncSessionPacket.VERSION_5)
                {
                    throw new PGPException("SKESK packet MUST be version 5 or later.");
                }

                byte[] hkdfInfo = keyData.getAAData(); // between v5 and v6, these bytes differ

                SecretKey secretKey;
                if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_5)
                {
                    secretKey = new SecretKeySpec(ikm, PGPUtil.getSymmetricCipherName(keyData.getEncAlgorithm()));
                }
                else if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_6)
                {
                    // HKDF
                    // secretKey := HKDF_sha256(ikm, hkdfInfo).generate()
                    int kekLen = SymmetricKeyUtils.getKeyLengthInOctets(keyData.getEncAlgorithm());
                    byte[] kek = aeadHelper.generateHKDFBytes(ikm, null, hkdfInfo, kekLen);
                    secretKey = new SecretKeySpec(kek, PGPUtil.getSymmetricCipherName(keyData.getEncAlgorithm()));
                }
                else
                {
                    throw new UnsupportedPacketVersionException("Unsupported SKESK packet version encountered: " + keyData.getVersion());
                }

                // AEAD
                Cipher aead = aeadHelper.createAEADCipher(keyData.getEncAlgorithm(), keyData.getAeadAlgorithm());
                int aeadMacLen = 128;
                byte[] authTag = keyData.getAuthTag();
                byte[] aeadIv = keyData.getIv();
                byte[] encSessionKey = keyData.getSecKeyData();

                // buf := encSessionKey || authTag
                byte[] buf = new byte[encSessionKey.size + authTag.size];
                Array::copyOf(encSessionKey,  encSessionKey.size);
                Array::copyOf(authTag,  authTag.size);

                // sessionData := AEAD(secretKey).decrypt(buf)
                byte[] sessionData;
                try
                {
                    JceAEADCipherUtil.setUpAeadCipher(aead, secretKey, Cipher.DECRYPT_MODE, aeadIv, aeadMacLen, hkdfInfo);

                    sessionData = aead.doFinal(buf, 0, buf.size);
                }
                catch (GeneralSecurityException e)
                {
                    throw new PGPException("unable to open stream: " + e.getMessage());
                }

                return sessionData;

            }

            // OpenPGP v4
            @Override
            public PGPDataDecryptor createDataDecryptor(boolean withIntegrityPacket, int encAlgorithm, byte[] key)
                throws PGPException
            {
                return helper.createDataDecryptor(withIntegrityPacket, encAlgorithm, key);
            }

            // OpenPGP v5
            @Override
            public PGPDataDecryptor createDataDecryptor(AEADEncDataPacket aeadEncDataPacket, PGPSessionKey sessionKey)
                throws PGPException
            {
                return aeadHelper.createOpenPgpV5DataDecryptor(aeadEncDataPacket, sessionKey);
            }

            // OpenPGP v6
            @Override
            public PGPDataDecryptor createDataDecryptor(SymmetricEncIntegrityPacket seipd, PGPSessionKey sessionKey)
                throws PGPException
            {
                return aeadHelper.createOpenPgpV6DataDecryptor(seipd, sessionKey);
            }
        }
    }

    public func recoverSessionData(keyAlgorithm: Int64, key: Array<Int8>, secKeyData: Array<Int8>): Array<Int8> {
    try                {
                    if (secKeyData != null && secKeyData.size > 0)
                    {
                        String cipherName = PGPUtil.getSymmetricCipherName(keyAlgorithm);
                        Cipher keyCipher = helper.createCipher(cipherName + "/CFB/NoPadding");
                        keyCipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, cipherName), new IvParameterSpec(new byte[keyCipher.getBlockSize()]));

                        return keyCipher.doFinal(secKeyData);
                    }
                    else
                    {
                        byte[] keyBytes = new byte[key.size + 1];

                        keyBytes[0] = (byte)keyAlgorithm;
                        Array::copyOf(key,  key.size);

                        return keyBytes;
                    }
                }
    catch (Exception e)                {
                    throw new PGPException("Exception recovering session info", e);
                }
    }

    public func recoverAEADEncryptedSessionData(keyData: SymmetricKeyEncSessionPacket, ikm: Array<Int8>): Array<Int8> {
    if (keyData.getVersion() < SymmetricKeyEncSessionPacket.VERSION_5)                {
                    throw new PGPException("SKESK packet MUST be version 5 or later.") {
    }
    let hkdfInfo: Array<Int8> = keyData.getAAData()
    // between v5 and v6, these bytes differ
    var secretKey: SecretKey
    if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_5)                {
                    secretKey = new SecretKeySpec(ikm, PGPUtil.getSymmetricCipherName(keyData.getEncAlgorithm())) {
    }
    else if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_6)                {
                    // HKDF
                    // secretKey := HKDF_sha256(ikm, hkdfInfo).generate()
                    int kekLen = SymmetricKeyUtils.getKeyLengthInOctets(keyData.getEncAlgorithm());
                    byte[] kek = aeadHelper.generateHKDFBytes(ikm, null, hkdfInfo, kekLen);
                    secretKey = new SecretKeySpec(kek, PGPUtil.getSymmetricCipherName(keyData.getEncAlgorithm()));
                }
    else                {
                    throw new UnsupportedPacketVersionException("Unsupported SKESK packet version encountered: " + keyData.getVersion());
                }
    // AEAD
    // AEAD
    let aead: Cipher = aeadHelper.createAEADCipher(keyData.getEncAlgorithm(), keyData.getAeadAlgorithm())
    let aeadMacLen: Int64 = 128
    let authTag: Array<Int8> = keyData.getAuthTag()
    let aeadIv: Array<Int8> = keyData.getIv()
    let encSessionKey: Array<Int8> = keyData.getSecKeyData()
    // buf := encSessionKey || authTag
    ionKey || authTag                byte[] buf = new byte[encSessionKey.size + authTag.size]
    Array::copyOf(encSessionKey,  encSessionKey.size)
    Array::copyOf(authTag,  authTag.size)
    // sessionData := AEAD(secretKey).decrypt(buf)
    Key).decrypt(buf)                byte[] sessionData;                try                {
                    JceAEADCipherUtil.setUpAeadCipher(aead, secretKey, Cipher.DECRYPT_MODE, aeadIv, aeadMacLen, hkdfInfo);

                    sessionData = aead.doFinal(buf, 0, buf.size);
                }
    catch (GeneralSecurityException e)                {
                    throw new PGPException("unable to open stream: " + e.getMessage());
                }
    return sessionData
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    return helper.createDataDecryptor(withIntegrityPacket, encAlgorithm, key)
    }

}