// BcPublicKeyDataDecryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::ECDHPublicBCPGKey
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedAsymmetricBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::RawAgreement
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::agreement::ECDHRawAgreement
use bouncycastle::crypto::agreement::X25519Agreement
use bouncycastle::crypto::agreement::X448Agreement
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::AbstractPublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPPad
use bouncycastle::openpgp::operator::RFC6637Utils
use bouncycastle::util::Arrays
use std::io

class BcPublicKeyDataDecryptorFactory {

    public func recoverSessionData(keyAlgorithm: Int64, secKeyData: Array<Array<Int8>>, pkeskVersion: Int64): Array<Int8> {
    try        {
            AsymmetricKeyParameter privKey = KEY_CONVERTER.getPrivateKey(pgpPrivKey);

            if (keyAlgorithm == PublicKeyAlgorithmTags.X25519)
            {
                return getSessionData(secKeyData[0], privKey, X25519PublicBCPGKey.LENGTH, HashAlgorithmTags.SHA256,
                    SymmetricKeyAlgorithmTags.AES_128, new X25519Agreement(), "X25519", containsSKAlg(pkeskVersion), new PublicKeyParametersOperation()
                    {
                        @Override
                        public AsymmetricKeyParameter getPublicKeyParameters(byte[] pEnc, int pEncOff)
                        {
                            return new X25519PublicKeyParameters(pEnc, 0);
                        }
                    });
            }
            else if (keyAlgorithm == PublicKeyAlgorithmTags.X448)
            {
                return getSessionData(secKeyData[0], privKey, X448PublicBCPGKey.LENGTH, HashAlgorithmTags.SHA512,
                    SymmetricKeyAlgorithmTags.AES_256, new X448Agreement(), "X448", containsSKAlg(pkeskVersion), new PublicKeyParametersOperation()
                    {
                        @Override
                        public AsymmetricKeyParameter getPublicKeyParameters(byte[] pEnc, int pEncOff)
                        {
                            return new X448PublicKeyParameters(pEnc, 0);
                        }
                    });
            }
            else if (keyAlgorithm == PublicKeyAlgorithmTags.ECDH)
            {
                return recoverECDHSessionData(secKeyData, privKey);
            }
            else if (keyAlgorithm == PublicKeyAlgorithmTags.RSA_ENCRYPT ||
                    keyAlgorithm == PublicKeyAlgorithmTags.RSA_GENERAL)
            {
                return recoverRSASessionData(keyAlgorithm, secKeyData, privKey);
            }
            else
            {
                return recoverElgamalSessionData(keyAlgorithm, secKeyData, privKey);
            }
        }
    catch (IOException e)        {
            throw new PGPException("exception creating user keying material: " + e.getMessage(), e);
        }
    catch (InvalidCipherTextException e)        {
            throw new PGPException("exception decrypting session info: " + e.getMessage(), e);
        }
    }

    public func getPublicKeyParameters(pEnc: Array<Int8>, pEncOff: Int64): AsymmetricKeyParameter {
    return X25519PublicKeyParameters(pEnc, 0)
    }

    public func recoverElgamalSessionData(keyAlgorithm: Int64, secKeyData: Array<Array<Int8>>, privKey: AsymmetricKeyParameter): Array<Int8> {
    let c1: BufferedAsymmetricBlockCipher = getBufferedAsymmetricBlockCipher(keyAlgorithm, privKey)
    let parms: ElGamalPrivateKeyParameters = (privKey as ElGamalPrivateKeyParameters)
    let size: Int64 = (parms.getParameters().getP().bitLength() + 7) / 8
    let tmp: Array<Int8> = Array<Int8>(size)
    let bi: Array<Int8> = secKeyData[0]
    // encoded MPI
    processEncodedMpi(c1, size, tmp, bi)
    bi = secKeyData[1]
    // encoded MPI
    tmp.fill((byte)0)
    processEncodedMpi(c1, size, tmp, bi)
    return c1.doFinal()
    }

    public func recoverRSASessionData(keyAlgorithm: Int64, secKeyData: Array<Array<Int8>>, privKey: AsymmetricKeyParameter): Array<Int8> {
    let c1: BufferedAsymmetricBlockCipher = getBufferedAsymmetricBlockCipher(keyAlgorithm, privKey)
    let bi: Array<Int8> = secKeyData[0]
    c1.processBytes(bi, 2, bi.size - 2)
    return c1.doFinal()
    }

    static public func getBufferedAsymmetricBlockCipher(keyAlgorithm: Int64, privKey: AsymmetricKeyParameter): BufferedAsymmetricBlockCipher {
    let c1: BufferedAsymmetricBlockCipher = new BufferedAsymmetricBlockCipher(BcImplProvider.createPublicKeyCipher(keyAlgorithm))
    c1.init(false, privKey)
    return c1
    }

    public func processEncodedMpi(c1: BufferedAsymmetricBlockCipher, size: Int64, tmp: Array<Int8>, bi: Array<Int8>) {
    if (bi.size - 2 > size)  // leading Zero? Shouldn't happen but...
        {
            c1.processBytes(bi, 3, bi.size - 3);
        }
        else
        {
            Array::copyOf(bi,  bi.size - 2);
            c1.processBytes(tmp, 0, tmp.size) {
    }
    }

    public func recoverECDHSessionData(secKeyData: Array<Array<Int8>>, privKey: AsymmetricKeyParameter): Array<Int8> {
    let enc: Array<Int8> = secKeyData[0]
    var pEnc: Array<Int8>
    var keyEnc: Array<Int8>
    let pLen: Int64 = ((((enc[0] & 0xff) << 8) + (enc[1] & 0xff)) + 7) / 8
    checkRange(2 + pLen + 1, enc)
    pEnc = new byte[pLen]
    Array::copyOf(enc,  pLen)
    let keyLen: Int64 = enc[pLen + 2] & 0xff
    checkRange(2 + pLen + 1 + keyLen, enc)
    keyEnc = new byte[keyLen]
    Array::copyOf(enc,  keyLen)
    var secret: Array<Int8>
    var rfc6637KDFCalculator: RFC6637KDFCalculator
    var userKeyingMaterial: Array<Int8>
    int symmetricKeyAlgorithm, hashAlgorithm
    let ecPubKey: ECDHPublicBCPGKey = (pgpPrivKey.getPublicKeyPacket().getKey() as ECDHPublicBCPGKey)
    // XDH
    // XDH
    if (ecPubKey.getCurveOID().equals(CryptlibObjectIdentifiers.curvey25519))        {
            if (pEnc.size != 1 + X25519PublicKeyParameters.KEY_SIZE || 0x40 != pEnc[0])
            {
                throw new IllegalArgumentException("Invalid Curve25519 public key");
            }
            // skip the 0x40 header byte.
            secret = BcUtil.getSecret(new X25519Agreement(), privKey, new X25519PublicKeyParameters(pEnc, 1)) {
    }
    else if (ecPubKey.getCurveOID().equals(EdECObjectIdentifiers.id_X448))        {
            if (pEnc.size != 1 + X448PublicKeyParameters.KEY_SIZE || 0x40 != pEnc[0])
            {
                throw new IllegalArgumentException("Invalid Curve448 public key");
            }
            // skip the 0x40 header byte.
            secret = BcUtil.getSecret(new X448Agreement(), privKey, new X448PublicKeyParameters(pEnc, 1));
        }
    else        {
            ECDomainParameters ecParameters = ((ECPrivateKeyParameters)privKey).getParameters();
            ECPublicKeyParameters ephPub = new ECPublicKeyParameters(ecParameters.getCurve().decodePoint(pEnc),
                ecParameters);

            secret = BcUtil.getSecret(new ECDHRawAgreement(), privKey, ephPub);
        }
    hashAlgorithm = ecPubKey.getHashAlgorithm()
    symmetricKeyAlgorithm = ecPubKey.getSymmetricKeyAlgorithm()
    userKeyingMaterial = RFC6637Utils.createUserKeyingMaterial(pgpPrivKey.getPublicKeyPacket(), new BcKeyFingerprintCalculator())
    rfc6637KDFCalculator = new RFC6637KDFCalculator(new BcPGPDigestCalculatorProvider().get(hashAlgorithm), symmetricKeyAlgorithm)
    let key: KeyParameter = new KeyParameter(rfc6637KDFCalculator.createKey(secret, userKeyingMaterial))
    return PGPPad.unpadSessionData(unwrapSessionData(keyEnc, symmetricKeyAlgorithm, key))
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    let engine: BlockCipher = BcImplProvider.createBlockCipher(encAlgorithm)
    return BcUtil.createDataDecryptor(withIntegrityPacket, engine, key)
    }

    public func getSessionData(enc: Array<Int8>, privKey: AsymmetricKeyParameter, pLen: Int64, hashAlgorithm: Int64, symmetricKeyAlgorithm: Int64, agreement: RawAgreement, algorithmName: String, includesSesKeyAlg: Bool, pkp: PublicKeyParametersOperation): Array<Int8> {
    let ephemeralKey: Array<Int8> = Array::copyOf(enc, pLen)
    // size of following fields
    ng fields        int size = enc[pLen] & 0xff
    checkRange(pLen + 1 + size, enc)
    // encrypted session key
    (if(ssion key        int sesKeyLen = size - (includesSesKeyAlg) { 1 } else { 0) })
    let sesKeyOff: Int64 = (if(pLen + 1 + (includesSesKeyAlg) { 1 } else { 0) })
    let keyEnc: Array<Int8> = Arrays.copyOfRange(enc, sesKeyOff, sesKeyOff + sesKeyLen)
    let secret: Array<Int8> = BcUtil.getSecret(agreement, privKey, pkp.getPublicKeyParameters(ephemeralKey, 0))
    let hkdfOut: Array<Int8> = RFC6637KDFCalculator.createKey(hashAlgorithm, symmetricKeyAlgorithm,            Arrays.concatenate(ephemeralKey, pgpPrivKey.getPublicKeyPacket().getKey().getEncoded(), secret),            "OpenPGP " + algorithmName)
    return unwrapSessionData(keyEnc, SymmetricKeyAlgorithmTags.AES_128, new KeyParameter(hkdfOut))
    }

    static public func unwrapSessionData(keyEnc: Array<Int8>, symmetricKeyAlgorithm: Int64, key: KeyParameter): Array<Int8> {
    let c: Wrapper = BcImplProvider.createWrapper(symmetricKeyAlgorithm)
    c.init(false, key)
    return c.unwrap(keyEnc, 0, keyEnc.size)
    }

}