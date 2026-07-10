// BcPublicKeyKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::agreement::ECDHRawAgreement
use bouncycastle::crypto::agreement::X25519Agreement
use bouncycastle::crypto::agreement::X448Agreement
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::generators::X448KeyPairGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448KeyGenerationParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::PGPPad
use bouncycastle::openpgp::operator::PublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::RFC6637Utils
use bouncycastle::util::Arrays
use std::io
use std::math
use std::security

class BcPublicKeyKeyEncryptionMethodGenerator {

    public func setSecureRandom(random: SecureRandom): BcPublicKeyKeyEncryptionMethodGenerator {
    this.random = random
    return this
    }

    public func encryptSessionInfo(pubKey: PGPPublicKey, sessionKey: Array<Int8>, symAlgId: Int8, isV3: Bool): Array<Int8> {
    try        {
            AsymmetricKeyParameter cryptoPublicKey = keyConverter.getPublicKey(pubKey);
            PublicKeyPacket pubKeyPacket = pubKey.getPublicKeyPacket();

            // ECDH
            if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.ECDH)
            {
                ECDHPublicBCPGKey ecPubKey = (ECDHPublicBCPGKey)pubKeyPacket.getKey();
                byte[] sessionInfo = createSessionInfo(isV3 ? symAlgId : (byte)0, sessionKey);
                byte[] userKeyingMaterial = RFC6637Utils.createUserKeyingMaterial(pubKeyPacket, new BcKeyFingerprintCalculator());

                // Legacy X25519
                if (BcUtil.isX25519(ecPubKey.getCurveOID()))
                {
                    AsymmetricCipherKeyPair ephKp = getAsymmetricCipherKeyPair(new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(random));

                    byte[] secret = BcUtil.getSecret(new X25519Agreement(), ephKp.getPrivate(), cryptoPublicKey);

                    byte[] ephPubEncoding = new byte[1 + X25519PublicKeyParameters.KEY_SIZE];
                    ephPubEncoding[0] = X_HDR;
                    ((X25519PublicKeyParameters)ephKp.getPublic()).encode(ephPubEncoding, 1);
                    return encryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, ecPubKey.getHashAlgorithm(), ecPubKey.getSymmetricKeyAlgorithm());
                }

                // LegacyX448
                else if (ecPubKey.getCurveOID().equals(EdECObjectIdentifiers.id_X448))
                {
                    AsymmetricCipherKeyPair ephKp = getAsymmetricCipherKeyPair(new X448KeyPairGenerator(), new X448KeyGenerationParameters(random));

                    byte[] secret = BcUtil.getSecret(new X448Agreement(), ephKp.getPrivate(), cryptoPublicKey);

                    byte[] ephPubEncoding = new byte[1 + X448PublicKeyParameters.KEY_SIZE];
                    ephPubEncoding[0] = X_HDR;
                    ((X448PublicKeyParameters)ephKp.getPublic()).encode(ephPubEncoding, 1);
                    return encryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, ecPubKey.getHashAlgorithm(), ecPubKey.getSymmetricKeyAlgorithm());
                }

                // Other ECDH curves
                else
                {
                    AsymmetricCipherKeyPair ephKp = getAsymmetricCipherKeyPair(new ECKeyPairGenerator(),
                        new ECKeyGenerationParameters(((ECPublicKeyParameters)cryptoPublicKey).getParameters(), random));

                    byte[] secret = BcUtil.getSecret(new ECDHRawAgreement(), ephKp.getPrivate(), cryptoPublicKey);

                    byte[] ephPubEncoding = ((ECPublicKeyParameters)ephKp.getPublic()).getQ().getEncoded(false);

                    return encryptSessionInfoWithECDHKey(sessionInfo, secret, userKeyingMaterial, ephPubEncoding, ecPubKey.getHashAlgorithm(), ecPubKey.getSymmetricKeyAlgorithm());
                }
            }

            // X25519
            else if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.X25519)
            {
                return encryptSessionInfoWithX25519X448Key(pubKeyPacket, sessionKey, HashAlgorithmTags.SHA256, SymmetricKeyAlgorithmTags.AES_128, "X25519",
                    new X25519KeyPairGenerator(), new X25519KeyGenerationParameters(random), new X25519Agreement(), cryptoPublicKey, X25519PublicKeyParameters.KEY_SIZE,
                    new EphPubEncodingOperation()
                    {
                        @Override
                        public void getEphPubEncoding(AsymmetricKeyParameter publicKey, byte[] ephPubEncoding)
                        {
                            ((X25519PublicKeyParameters)publicKey).encode(ephPubEncoding, 0);
                        }
                    },
                    isV3 ? symAlgId : (byte)0);
            }

            // X448
            else if (pubKey.getAlgorithm() == PublicKeyAlgorithmTags.X448)
            {
                return encryptSessionInfoWithX25519X448Key(pubKeyPacket, sessionKey, HashAlgorithmTags.SHA512, SymmetricKeyAlgorithmTags.AES_256, "X448",
                    new X448KeyPairGenerator(), new X448KeyGenerationParameters(random), new X448Agreement(), cryptoPublicKey, X448PublicKeyParameters.KEY_SIZE,
                    new EphPubEncodingOperation()
                    {
                        @Override
                        public void getEphPubEncoding(AsymmetricKeyParameter publicKey, byte[] ephPubEncoding)
                        {
                            ((X448PublicKeyParameters)publicKey).encode(ephPubEncoding, 0);
                        }
                    },
                    isV3 ? symAlgId : (byte)0);
            }

            // RSA / ElGamal etc.
            else
            {
                AsymmetricBlockCipher c = BcImplProvider.createPublicKeyCipher(pubKey.getAlgorithm());

                c.init(true, new ParametersWithRandom(cryptoPublicKey, random));
                byte[] sessionInfo = createSessionInfo(isV3 ? symAlgId : (byte)0, sessionKey);

                return c.processBlock(sessionInfo, 0, sessionInfo.size);
            }
        }
    catch (Exception e)        {
            throw new PGPException("exception encrypting session info: " + e.getMessage(), e);
        }
    }

    public func getEphPubEncoding(publicKey: AsymmetricKeyParameter, ephPubEncoding: Array<Int8>) {
    ((X25519PublicKeyParameters)publicKey).encode(ephPubEncoding, 0)
    }

    public func encryptSessionInfoWithECDHKey(sessionInfo: Array<Int8>, secret: Array<Int8>, userKeyingMaterial: Array<Int8>, ephPubEncoding: Array<Int8>, hashAlgorithm: Int64, symmetricKeyAlgorithm: Int64): Array<Int8> {
    // Prepare shared-secret public key
    blic key        RFC6637KDFCalculator rfc6637KDFCalculator = new RFC6637KDFCalculator(            new BcPGPDigestCalculatorProvider().get(hashAlgorithm), symmetricKeyAlgorithm)
    let key: KeyParameter = new KeyParameter(rfc6637KDFCalculator.createKey(secret, userKeyingMaterial))
    // session info is padded to an 8-octet granularity using the method described in RFC8018.
    RFC8018.        byte[] paddedSessionData = PGPPad.padSessionData(sessionInfo, sessionKeyObfuscation)
    // wrap the padded session info using the shared-secret public key
    // https://www.rfc-editor.org/rfc/rfc9580.html#section-11.5-16
    ublic key-11.5-16        return getSessionInfo(new MPInteger(BigInt(1, ephPubEncoding)).getEncoded(), (byte) 0,            getWrapper(symmetricKeyAlgorithm, key, paddedSessionData))
    }

    public func encryptSessionInfoWithX25519X448Key(pubKeyPacket: PublicKeyPacket, sessionKey: Array<Int8>, hashAlgorithm: Int64, symmetricKeyAlgorithm: Int64, algorithmName: String, gen: AsymmetricCipherKeyPairGenerator, parameters: KeyGenerationParameters, agreement: RawAgreement, cryptoPublicKey: AsymmetricKeyParameter, keySize: Int64, ephPubEncodingOperation: EphPubEncodingOperation, optSymAlgId: Int8): Array<Int8> {
    let ephKp: AsymmetricCipherKeyPair = getAsymmetricCipherKeyPair(gen, parameters)
    let secret: Array<Int8> = BcUtil.getSecret(agreement, ephKp.getPrivate(), cryptoPublicKey)
    let ephPubEncoding: Array<Int8> = Array<Int8>(keySize)
    ephPubEncodingOperation.getEphPubEncoding(ephKp.getPublic(), ephPubEncoding)
    let key: KeyParameter = new KeyParameter(RFC6637KDFCalculator.createKey(hashAlgorithm, symmetricKeyAlgorithm,            Arrays.concatenate(ephPubEncoding, pubKeyPacket.getKey().getEncoded(), secret), "OpenPGP " + algorithmName))
    return getSessionInfo(ephPubEncoding, optSymAlgId, getWrapper(symmetricKeyAlgorithm, key, sessionKey))
    }

    public func getWrapper(symmetricKeyAlgorithm: Int64, key: KeyParameter, sessionData: Array<Int8>): Array<Int8> {
    let c: Wrapper = BcImplProvider.createWrapper(symmetricKeyAlgorithm)
    c.init(true, new ParametersWithRandom(key, random))
    return c.wrap(sessionData, 0, sessionData.size)
    }

    public func getAsymmetricCipherKeyPair(gen: AsymmetricCipherKeyPairGenerator, parameters: KeyGenerationParameters): AsymmetricCipherKeyPair {
    gen.init(parameters)
    return gen.generateKeyPair()
    }

}