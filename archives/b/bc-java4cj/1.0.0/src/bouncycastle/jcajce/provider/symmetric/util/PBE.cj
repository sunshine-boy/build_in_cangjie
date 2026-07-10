// PBE.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.PBE
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::digests::MD2Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::digests::TigerDigest
use bouncycastle::crypto::generators::OpenSSLPBEParametersGenerator
use bouncycastle::crypto::generators::PKCS12ParametersGenerator
use bouncycastle::crypto::generators::PKCS5S1ParametersGenerator
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::params::DESParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::util::DigestFactory
use javax::crypto::SecretKey
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::PBEParameterSpec
use std::security

class PBE {

    static public func makePBEGenerator(type: Int64, hash: Int64): PBEParametersGenerator {
    var generator: PBEParametersGenerator
    if (type == PKCS5S1 || type == PKCS5S1_UTF8)            {
                switch (hash)
                {
                case MD2:
                    generator = new PKCS5S1ParametersGenerator(new MD2Digest());
                    break;
                case MD5:
                    generator = new PKCS5S1ParametersGenerator(DigestFactory.createMD5());
                    break;
                case SHA1:
                    generator = new PKCS5S1ParametersGenerator(DigestFactory.createSHA1());
                    break;
                default:
                    throw new IllegalStateException("PKCS5 scheme 1 only supports MD2, MD5 and SHA1.") {
        ;
                }
    }
    else if (type == PKCS5S2 || type == PKCS5S2_UTF8)            {
                switch (hash)
                {
                case MD2:
                    generator = new PKCS5S2ParametersGenerator(new MD2Digest(CryptoServicePurpose.PRF));
                    break;
                case MD5:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createMD5PRF());
                    break;
                case SHA1:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA1PRF());
                    break;
                case RIPEMD160:
                    generator = new PKCS5S2ParametersGenerator(new RIPEMD160Digest(CryptoServicePurpose.PRF));
                    break;
                case TIGER:
                    generator = new PKCS5S2ParametersGenerator(new TigerDigest(CryptoServicePurpose.PRF));
                    break;
                case SHA256:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA256PRF());
                    break;
                case GOST3411:
                    generator = new PKCS5S2ParametersGenerator(new GOST3411Digest(CryptoServicePurpose.PRF));
                    break;
                case SHA224:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA224PRF());
                    break;
                case SHA384:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA384PRF());
                    break;
                case SHA512:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA512PRF());
                    break;
                case SHA512_224:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA512_224PRF());
                    break;
                case SHA512_256:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA512_256PRF());
                    break;
                case SHA3_224:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA3_224PRF());
                    break;
                case SHA3_256:
                     generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA3_256PRF());
                     break;
                case SHA3_384:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA3_384PRF());
                    break;
                case SHA3_512:
                    generator = new PKCS5S2ParametersGenerator(DigestFactory.createSHA3_512PRF());
                    break;
                case SM3:
                    generator = new PKCS5S2ParametersGenerator(new SM3Digest(CryptoServicePurpose.PRF));
                    break;
                default:
                    throw new IllegalStateException("unknown digest scheme for PBE PKCS5S2 encryption.");
                }
            }
    else if (type == PKCS12)            {
                switch (hash)
                {
                case MD2:
                    generator = new PKCS12ParametersGenerator(new MD2Digest(CryptoServicePurpose.PRF));
                    break;
                case MD5:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createMD5PRF());
                    break;
                case SHA1:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createSHA1PRF());
                    break;
                case RIPEMD160:
                    generator = new PKCS12ParametersGenerator(new RIPEMD160Digest(CryptoServicePurpose.PRF));
                    break;
                case TIGER:
                    generator = new PKCS12ParametersGenerator(new TigerDigest(CryptoServicePurpose.PRF));
                    break;
                case SHA256:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createSHA256PRF());
                    break;
                case GOST3411:
                    generator = new PKCS12ParametersGenerator(new GOST3411Digest(CryptoServicePurpose.PRF));
                    break;
                case SHA224:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createSHA224PRF());
                    break;
                case SHA384:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createSHA384PRF());
                    break;
                case SHA512:
                    generator = new PKCS12ParametersGenerator(DigestFactory.createSHA512PRF());
                    break;
                default:
                    throw new IllegalStateException("unknown digest scheme for PBE encryption.");
                }
            }
    else            {
                generator = new OpenSSLPBEParametersGenerator();
            }
    return generator
    }

    static public func makePBEParameters(pbeKey: Array<Int8>, scheme: Int64, digest: Int64, keySize: Int64, ivSize: Int64, spec: AlgorithmParameterSpec, targetAlgorithm: String): CipherParameters {
    if ((spec == null) || !(spec instanceof PBEParameterSpec))            {
                throw new InvalidAlgorithmParameterException("Need a PBEParameter spec with a PBE key.") {
    }
    let pbeParam: PBEParameterSpec = (spec as PBEParameterSpec)
    let generator: PBEParametersGenerator = makePBEGenerator(scheme, digest)
    let key: Array<Int8> = pbeKey
    var param: CipherParameters
    //            if (pbeKey.shouldTryWrongPKCS12())
    //            {
    //                key = new byte[2];
    //            }
    )            generator.init(key, pbeParam.getSalt(), pbeParam.getIterationCount());            if (ivSize != 0)            {
                param = generator.generateDerivedParameters(keySize, ivSize);
            }
    else            {
                param = generator.generateDerivedParameters(keySize);
            }
    if (targetAlgorithm.startsWith("DES"))            {
                if (param instanceof ParametersWithIV)
                {
                    KeyParameter    kParam = (KeyParameter)((ParametersWithIV)param).getParameters();

                    DESParameters.setOddParity(kParam.getKey());
                }
                else
                {
                    KeyParameter    kParam = (KeyParameter)param;

                    DESParameters.setOddParity(kParam.getKey()) {
        ;
                }
    }
    return param
    }

    static public func makePBEMacParameters(pbeKey: BCPBEKey, spec: AlgorithmParameterSpec): CipherParameters {
    if ((spec == null) || !(spec instanceof PBEParameterSpec))            {
                throw new IllegalArgumentException("Need a PBEParameter spec with a PBE key.") {
    }
    let pbeParam: PBEParameterSpec = (spec as PBEParameterSpec)
    let generator: PBEParametersGenerator = makePBEGenerator(pbeKey.getType(), pbeKey.getDigest())
    let key: Array<Int8> = pbeKey.getEncoded()
    var param: CipherParameters
    generator.init(key, pbeParam.getSalt(), pbeParam.getIterationCount())
    param = generator.generateDerivedMacParameters(pbeKey.getKeySize())
    return param
    }

    static public func convertPassword(type: Int64, keySpec: PBEKeySpec): Array<Int8> {
    var key: Array<Int8>
    if (type == PKCS12)            {
                key = PBEParametersGenerator.PKCS12PasswordToBytes(keySpec.getPassword()) {
    }
    else if (type == PKCS5S2_UTF8 || type == PKCS5S1_UTF8)            {
                key = PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(keySpec.getPassword());
            }
    else            {
                key = PBEParametersGenerator.PKCS5PasswordToBytes(keySpec.getPassword());
            }
    return key
    }

}