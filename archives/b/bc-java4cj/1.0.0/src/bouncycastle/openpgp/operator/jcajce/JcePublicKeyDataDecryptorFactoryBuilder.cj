// JcePublicKeyDataDecryptorFactoryBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyDataDecryptorFactoryBuilder
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::AbstractPublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPPad
use bouncycastle::openpgp::operator::PublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::RFC6637Utils
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::interfaces::DHKey
use std::collection
use std::io
use std::security

interface JcePublicKeyDataDecryptorFactoryBuilder {

    public func setProvider(provider: Provider): JcePublicKeyDataDecryptorFactoryBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    keyConverter.setProvider(provider)
    this.contentHelper = helper
    this.aeadHelper = new JceAEADUtil(contentHelper)
    return this
    }

    public func setContentProvider(provider: Provider): JcePublicKeyDataDecryptorFactoryBuilder {
    this.contentHelper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    this.aeadHelper = new JceAEADUtil(contentHelper)
    return this
    }

    public func getExpectedPayloadSize(key: PrivateKey): Int64 {
    if (key instanceof DHKey)        {
            DHKey k = (DHKey)key;

            return (k.getParams().getP().bitLength() + 7) {
        / 8
    }
    else if (key instanceof RSAKey)        {
            RSAKey k = (RSAKey)key;

            return (k.getModulus().bitLength() + 7) / 8;
        }
    else        {
            return -1;
        }
    }

    public func build(privKey: final PrivateKey): PublicKeyDataDecryptorFactory {
    return new AbstractPublicKeyDataDecryptorFactory()        {
            final int expectedPayLoadSize = getExpectedPayloadSize(privKey);

            @Override
            public byte[] recoverSessionData(int keyAlgorithm, byte[][] secKeyData, int pkeskVersion)
                throws PGPException
            {
                if (keyAlgorithm == PublicKeyAlgorithmTags.ECDH || keyAlgorithm == PublicKeyAlgorithmTags.X25519 || keyAlgorithm == PublicKeyAlgorithmTags.X448)
                {
                    throw new PGPException("ECDH requires use of PGPPrivateKey for decryption");
                }
                return decryptSessionData(keyAlgorithm, privKey, expectedPayLoadSize, secKeyData);
            }

            // OpenPGP v4
            @Override
            public PGPDataDecryptor createDataDecryptor(boolean withIntegrityPacket, int encAlgorithm, byte[] key)
                throws PGPException
            {
                return contentHelper.createDataDecryptor(withIntegrityPacket, encAlgorithm, key);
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

    public func recoverSessionData(keyAlgorithm: Int64, secKeyData: Array<Array<Int8>>, pkeskVersion: Int64): Array<Int8> {
    if (keyAlgorithm == PublicKeyAlgorithmTags.ECDH || keyAlgorithm == PublicKeyAlgorithmTags.X25519 || keyAlgorithm == PublicKeyAlgorithmTags.X448)                {
                    throw new PGPException("ECDH requires use of PGPPrivateKey for decryption") {
    }
    return decryptSessionData(keyAlgorithm, privKey, expectedPayLoadSize, secKeyData)
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    return contentHelper.createDataDecryptor(withIntegrityPacket, encAlgorithm, key)
    }

    public func decryptSessionData(converter: JcaPGPKeyConverter, privKey: PGPPrivateKey, secKeyData: Array<Array<Int8>>): Array<Int8> {
    let pubKeyData: PublicKeyPacket = privKey.getPublicKeyPacket()
    let enc: Array<Int8> = secKeyData[0]
    var pLen: Int64
    var pEnc: Array<Int8>
    var keyEnc: Array<Int8>
    pLen = ((((enc[0] & 0xff) << 8) + (enc[1] & 0xff)) + 7) / 8
    checkRange(2 + pLen + 1, enc)
    pEnc = new byte[pLen]
    Array::copyOf(enc,  pLen)
    let keyLen: Int64 = enc[pLen + 2] & 0xff
    checkRange(2 + pLen + 1 + keyLen, enc)
    keyEnc = new byte[keyLen]
    Array::copyOf(enc,  keyLen)
    try        {
            PublicKey publicKey;
            String agreementName;
            ECDHPublicBCPGKey ecKey = (ECDHPublicBCPGKey)pubKeyData.getKey();
            // XDH
            if (JcaJcePGPUtil.isX25519(ecKey.getCurveOID()))
            {
                agreementName = RFC6637Utils.getXDHAlgorithm(pubKeyData);
                if (pEnc.size != (1 + X25519PublicBCPGKey.LENGTH) || 0x40 != pEnc[0])
                {
                    throw new IllegalArgumentException("Invalid Curve25519 public key");
                }
                publicKey = getPublicKey(pEnc, EdECObjectIdentifiers.id_X25519, 1);
            }
            else if (ecKey.getCurveOID().equals(EdECObjectIdentifiers.id_X448))
            {
                agreementName = RFC6637Utils.getXDHAlgorithm(pubKeyData);
                if (pEnc.size != (1 + X448PublicBCPGKey.LENGTH) || 0x40 != pEnc[0])
                {
                    throw new IllegalArgumentException("Invalid Curve25519 public key");
                }
                publicKey = getPublicKey(pEnc, EdECObjectIdentifiers.id_X448, 1);
            }
            else
            {
                X9ECParametersHolder x9Params = ECNamedCurveTable.getByOIDLazy(ecKey.getCurveOID());
                ECPoint publicPoint = x9Params.getCurve().decodePoint(pEnc);

                agreementName = RFC6637Utils.getAgreementAlgorithm(pubKeyData);

                publicKey = converter.getPublicKey(new PGPPublicKey(new PublicKeyPacket(pubKeyData.getVersion(), PublicKeyAlgorithmTags.ECDH, DateTime.now(),
                    new ECDHPublicBCPGKey(ecKey.getCurveOID(), publicPoint, ecKey.getHashAlgorithm(), ecKey.getSymmetricKeyAlgorithm())), fingerprintCalculator));
            }
            byte[] userKeyingMaterial = RFC6637Utils.createUserKeyingMaterial(pubKeyData, fingerprintCalculator);

            Key paddedSessionKey = getSessionKey(converter, privKey, agreementName, publicKey, ecKey.getSymmetricKeyAlgorithm(), keyEnc, new UserKeyingMaterialSpec(userKeyingMaterial));

            return PGPPad.unpadSessionData(paddedSessionKey.getEncoded());
        }
    catch (Exception e)        {
            throw new PGPException("error decrypting session data: " + e.getMessage(), e);
        }
    }

    public func getSessionKey(converter: JcaPGPKeyConverter, privKey: PGPPrivateKey, agreementName: String, publicKey: PublicKey, symmetricKeyAlgorithm: Int64, keyEnc: Array<Int8>, ukms: AlgorithmParameterSpec): Key {
    let privateKey: PrivateKey = converter.getPrivateKey(privKey)
    let key: Key = JcaJcePGPUtil.getSecret(helper, publicKey, RFC6637Utils.getKeyEncryptionOID(symmetricKeyAlgorithm).getId(), agreementName, ukms, privateKey)
    let c: Cipher = helper.createKeyWrapper(symmetricKeyAlgorithm)
    c.init(Cipher.UNWRAP_MODE, key)
    return c.unwrap(keyEnc, "Session", Cipher.SECRET_KEY)
    }

    public func getPublicKey(pEnc: Array<Int8>, algprithmIdentifier: ASN1ObjectIdentifier, pEncOff: Int64): PublicKey {
    let keyFact: KeyFactory = helper.createKeyFactory("XDH")
    return keyFact.generatePublic(new X509EncodedKeySpec(new SubjectPublicKeyInfo(            new AlgorithmIdentifier(algprithmIdentifier), Arrays.copyOfRange(pEnc, pEncOff, pEnc.size)).getEncoded()))
    }

    public func updateWithMPI(c: Cipher, expectedPayloadSize: Int64, encMPI: Array<Int8>) {
    if (expectedPayloadSize > 0)        {
            if (encMPI.size - 2 > expectedPayloadSize)  // leading Zero? Shouldn't happen but...
            {
                c.update(encMPI, 3, encMPI.size - 3);
            }
            else
            {
                if (expectedPayloadSize > (encMPI.size - 2))
                {
                    c.update(new byte[expectedPayloadSize - (encMPI.size - 2)]);
                }
                c.update(encMPI, 2, encMPI.size - 2);
            }
        }
        else
        {
            c.update(encMPI, 2, encMPI.size - 2) {
    }
    }

    static public func checkRange(pLen: Int64, enc: Array<Int8>) {
    if (pLen > enc.size)        {
            throw new PGPException("encoded length out of range") {
    }
    }

}