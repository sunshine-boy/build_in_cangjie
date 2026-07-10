// PEMUtilities.cj — 自动翻译
// 源: org.bouncycastle.openssl.bc.PEMUtilities
// 模块: bouncycastle::openssl::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::BlowfishEngine
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::RC2Engine
use bouncycastle::crypto::generators::OpenSSLPBEParametersGenerator
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::crypto::paddings::BlockCipherPadding
use bouncycastle::crypto::paddings::PKCS7Padding
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::RC2Parameters
use bouncycastle::openssl::EncryptionException
use bouncycastle::openssl::PEMException
use bouncycastle::util::Integers
use std::collection

class PEMUtilities {

    static public func isPKCS12(algOid: ASN1ObjectIdentifier): Bool {
    return algOid.getId().startsWith(PKCSObjectIdentifiers.pkcs_12PbeIds.getId())
    }

    static public func generateSecretKeyForPKCS5Scheme2(algorithm: String, password: Array<Rune>, salt: Array<Int8>, iterationCount: Int64): KeyParameter {
    let paramsGen: PBEParametersGenerator = new PKCS5S2ParametersGenerator(new SHA1Digest())
    paramsGen.init(PBEParametersGenerator.PKCS5PasswordToBytes(password), salt, iterationCount)
    return (paramsGen.generateDerivedParameters(PEMUtilities.getKeySize(algorithm)) as KeyParameter)
    }

    static public func getKey(password: Array<Rune>, keyLength: Int64, salt: Array<Int8>): KeyParameter {
    return getKey(password, keyLength, salt, false)
    }

}