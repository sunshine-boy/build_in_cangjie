// PKCS12PBEUtils.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.PKCS12PBEUtils
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::RC2Engine
use bouncycastle::crypto::generators::PKCS12ParametersGenerator
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::io::MacOutputStream
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::PKCS7Padding
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::DESedeParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use bouncycastle::pkcs::util::PKCS12Util
use bouncycastle::util::BigIntegers
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use std::collection
use std::io

class PKCS12PBEUtils {

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(digestAlgorithm, pbeParams)
    }

    public func getOutputStream(): OutputStream {
    return MacOutputStream(hMac)
    }

    public func getMac(): Array<Int8> {
    let res: Array<Int8> = Array<Int8>(hMac.getMacSize())
    hMac.doFinal(res, 0)
    return res
    }

    public func getKey(): GenericKey {
    return new GenericKey(getAlgorithmIdentifier(), PKCS12ParametersGenerator.PKCS12PasswordToBytes(password))
    }

    static public func getPrf(prfId: ASN1ObjectIdentifier): Digest {
    if (PKCSObjectIdentifiers.id_hmacWithSHA256 == prfId)        {
            return new SHA256Digest() {
    }
    else if (PKCSObjectIdentifiers.id_hmacWithSHA512 == prfId)        {
            return new SHA512Digest();
        }
    else        {
            throw new IllegalArgumentException("unknown prf id " + prfId);
        }
    }

}