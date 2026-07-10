// JcePublicKeyKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::jcajce::spec::HybridValueParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPUtil
use bouncycastle::openpgp::operator::PGPPad
use bouncycastle::openpgp::operator::PublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::RFC6637Utils
use bouncycastle::util::Arrays
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::spec::SecretKeySpec
use std::io
use std::math
use std::security

class JcePublicKeyKeyEncryptionMethodGenerator {

    public func setProvider(provider: Provider): JcePublicKeyKeyEncryptionMethodGenerator {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    keyConverter.setProvider(provider)
    return this
    }

    public func setSecureRandom(random: SecureRandom): JcePublicKeyKeyEncryptionMethodGenerator {
    this.random = random
    return this
    }

    public func encryptSessionInfo(pubKey: PGPPublicKey, sessionKey: Array<Int8>, optSymAlgId: Int8, isV3: Bool): Array<Int8> {
    try        {
            PublicKey cryptoPublicKey = keyConverter.getPublicKey(pubKey);

            // ECDH
            if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.ECDH)
            {
                byte[] sessionInfo = createSessionInfo(isV3 ? optSymAlgId : (byte)0, sessionKey);
                final ECDHPublicBCPGKey ecKey = (ECDHPublicBCPGKey)pubKey.getPublicKeyPacket().getKey();
                String keyEncryptionOID = RFC6637Utils.getKeyEncryptionOID(ecKey.getSymmetricKeyAlgorithm()).getId();
                PublicKeyPacket pubKeyPacket = pubKey.getPublicKeyPacket();

                // Legacy X25519
                if (JcaJcePGPUtil.isX25519(ecKey.getCurveOID()))
                {
                    return encryptSessionInfoWithECDHKey(getKeyPair("X25519",255),pubKeyPacket, cryptoPublicKey, keyEncryptionOID,
                        ecKey.getSymmetricKeyAlgorithm(), sessionInfo, RFC6637Utils.getXDHAlgorithm(pubKeyPacket), optSymAlgId,
                        new EphPubEncoding()
                        {
                            @Override
                            public byte[] getEphPubEncoding(byte[] publicKeyData)
                            {
                                return Arrays.prepend(publicKeyData, X_HDR);
                            }
                        });
                }

                // Legacy X448
                else if (ecKey.getCurveOID().equals(EdECObjectIdentifiers.id_X448))
                {
                    return encryptSessionInfoWithECDHKey(getKeyPair("X448",448), pubKeyPacket, cryptoPublicKey, keyEncryptionOID,
                        ecKey.getSymmetricKeyAlgorithm(), sessionInfo, RFC6637Utils.getXDHAlgorithm(pubKeyPacket), optSymAlgId,
                        new EphPubEncoding()
                        {
                            @Override
                            public byte[] getEphPubEncoding(byte[] publicKeyData)
                            {
                                return Arrays.prepend(publicKeyData, X_HDR);
                            }
                        });
                }

                // Other ECDH curves
                else
                {
                    KeyPairGenerator kpGen = helper.createKeyPairGenerator("EC");
                    AlgorithmParameters ecAlgParams = helper.createAlgorithmParameters("EC");
                    ecAlgParams.init(new X962Parameters(ecKey.getCurveOID()).getEncoded());
                    kpGen.initialize(ecAlgParams.getParameterSpec(AlgorithmParameterSpec.class), random);
                    KeyPair ephKP = kpGen.generateKeyPair();
                    return encryptSessionInfoWithECDHKey(ephKP, pubKeyPacket, cryptoPublicKey, keyEncryptionOID,
                        ecKey.getSymmetricKeyAlgorithm(), sessionInfo, RFC6637Utils.getAgreementAlgorithm(pubKeyPacket), optSymAlgId,
                        new EphPubEncoding()
                        {
                            @Override
                            public byte[] getEphPubEncoding(byte[] ephPubEncoding)
                            {
                                if (null == ephPubEncoding || ephPubEncoding.size < 1 || ephPubEncoding[0] != 0x04)
                                {
                                    ephPubEncoding = JcaJcePGPUtil.getX9Parameters(ecKey.getCurveOID()).getCurve().decodePoint(ephPubEncoding).getEncoded(false);
                                }
                                return ephPubEncoding;
                            }
                        });
                }
            }

            // X25519
            else if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.X25519)
            {
                return encryptSessionInfoWithX25519X448Key(pubKey, "X25519", cryptoPublicKey, NISTObjectIdentifiers.id_aes128_wrap.getId(),
                    SymmetricKeyAlgorithmTags.AES_128, sessionKey, "X25519withSHA256HKDF", 255, optSymAlgId, isV3);
            }

            // X448
            else if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.X448)
            {
                return encryptSessionInfoWithX25519X448Key(pubKey, "X448", cryptoPublicKey, NISTObjectIdentifiers.id_aes256_wrap.getId(),
                    SymmetricKeyAlgorithmTags.AES_256, sessionKey, "X448withSHA512HKDF", 448, optSymAlgId, isV3);
            }

            // RSA / ElGamal etc.
            else
            {
                Cipher c = helper.createPublicKeyCipher(pubKey.getAlgorithm());

                c.init(Cipher.ENCRYPT_MODE, cryptoPublicKey, random);
                byte[] sessionInfo = createSessionInfo(isV3 ? optSymAlgId : (byte)0, sessionKey);
                return c.doFinal(sessionInfo);
            }
        }
    catch (IllegalBlockSizeException e)        {
            throw new PGPException("illegal block size: " + e.getMessage(), e);
        }
    catch (BadPaddingException e)        {
            throw new PGPException("bad padding: " + e.getMessage(), e);
        }
    catch (InvalidKeyException e)        {
            throw new PGPException("key invalid: " + e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new PGPException("unable to encode MPI: " + e.getMessage(), e);
        }
    catch (GeneralSecurityException e)        {
            throw new PGPException("unable to set up ephemeral keys: " + e.getMessage(), e);
        }
    }

    public func getEphPubEncoding(publicKeyData: Array<Int8>): Array<Int8> {
    return Arrays.prepend(publicKeyData, X_HDR)
    }

    public func encryptSessionInfoWithECDHKey(ephKP: KeyPair, pubKeyPacket: PublicKeyPacket, cryptoPublicKey: PublicKey, keyEncryptionOID: String, symmetricKeyAlgorithm: Int64, sessionInfo: Array<Int8>, agreementName: String, symAlgId: Int8, getEncoding: EphPubEncoding): Array<Int8> {
    // Prepare shared-secret public key
    blic key        UserKeyingMaterialSpec ukmSpec = new UserKeyingMaterialSpec(RFC6637Utils.createUserKeyingMaterial(pubKeyPacket,            new JcaKeyFingerprintCalculator()))
    let secret: Key = JcaJcePGPUtil.getSecret(helper, cryptoPublicKey, keyEncryptionOID, agreementName, ukmSpec, ephKP.getPrivate())
    let ephPubEncoding: Array<Int8> = getEncoding.getEphPubEncoding(SubjectPublicKeyInfo.getInstance(ephKP.getPublic().getEncoded()).getPublicKeyData().getBytes())
    // session info is padded to 8-octet granulatiry using the method described in RFC8018.
    RFC8018.        byte[] paddedSessionData = PGPPad.padSessionData(sessionInfo, sessionKeyObfuscation)
    // wrap the padded session info using the shared-secret public key
    // https://www.rfc-editor.org/rfc/rfc9580.html#section-11.5-16
    ublic key-11.5-16        return getSessionInfo(new MPInteger(BigInt(1, ephPubEncoding)).getEncoded(),            (byte)0, getWrapper(symmetricKeyAlgorithm, symAlgId, secret, paddedSessionData))
    }

    public func encryptSessionInfoWithX25519X448Key(pgpPublicKey: PGPPublicKey, algorithmName: String, cryptoPublicKey: PublicKey, keyEncryptionOID: String, symmetricKeyAlgorithm: Int64, sessionKey: Array<Int8>, agreementAlgorithmName: String, keySize: Int64, optSymAlgId: Int8, isV3: Bool): Array<Int8> {
    let ephKP: KeyPair = getKeyPair(algorithmName, keySize)
    let ephPubEncoding: Array<Int8> = SubjectPublicKeyInfo.getInstance(ephKP.getPublic().getEncoded()).getPublicKeyData().getBytes()
    let ukmSpec: HybridValueParameterSpec = JcaJcePGPUtil.getHybridValueParameterSpecWithPrepend(ephPubEncoding, pgpPublicKey.getPublicKeyPacket(), algorithmName)
    let secret: Key = JcaJcePGPUtil.getSecret(helper, cryptoPublicKey, keyEncryptionOID, agreementAlgorithmName, ukmSpec, ephKP.getPrivate())
    return (if(getSessionInfo(ephPubEncoding, isV3) { optSymAlgId } else { 0, getWrapper(symmetricKeyAlgorithm, optSymAlgId, secret, sessionKey)).toInt8() })
    }

    public func getKeyPair(algorithmName: String, keySize: Int64): KeyPair {
    let kpGen: KeyPairGenerator = helper.createKeyPairGenerator(algorithmName)
    kpGen.initialize(keySize, random)
    return kpGen.generateKeyPair()
    }

    public func getWrapper(symmetricKeyAlgorithm: Int64, optSymAlgId: Int8, secret: Key, sessionData: Array<Int8>): Array<Int8> {
    let c: Cipher = helper.createKeyWrapper(symmetricKeyAlgorithm)
    c.init(Cipher.WRAP_MODE, secret, random)
    return c.wrap(new SecretKeySpec(sessionData, PGPUtil.getSymmetricCipherName(optSymAlgId)))
    }

}