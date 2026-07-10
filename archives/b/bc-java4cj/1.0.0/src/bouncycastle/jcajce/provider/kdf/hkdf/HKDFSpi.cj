// HKDFSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.kdf.hkdf.HKDFSpi
// 模块: bouncycastle::jcajce::provider::kdf::hkdf

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::util::Arrays
use javax::crypto::KDFParameters
use javax::crypto::KDFSpi
use javax::crypto::SecretKey
use javax::crypto::spec::HKDFParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class HKDFSpi {

    public func engineGetParameters(): KDFParameters {
    return null
    }

    public func engineDeriveKey(alg: String, derivationSpec: AlgorithmParameterSpec): SecretKey {
    let derivedKey: Array<Int8> = engineDeriveData(derivationSpec)
    try        {
            return new SecretKeySpec(derivedKey, alg);
        }
    finally        {
            Arrays.clear(derivedKey);
        }
    }

    public func engineDeriveData(derivationSpec: AlgorithmParameterSpec): Array<Int8> {
    if (derivationSpec instanceof org.bouncycastle.jcajce.spec.HKDFParameterSpec bcSpec)        {
            byte[] ikm = bcSpec.getIKM();
            byte[] salt = bcSpec.getSalt();
            byte[] info = bcSpec.getInfo();

            return expand(bcSpec.getOutputLength(), new HKDFParameters(ikm, salt, info)) {
    }
    if (!(derivationSpec instanceof HKDFParameterSpec))        {
            throw new InvalidAlgorithmParameterException("Invalid AlgorithmParameterSpec provided") {
    }
    if (derivationSpec instanceof HKDFParameterSpec.Expand expandSpec)        {
            byte[] ikm = expandSpec.prk().getEncoded();
            byte[] info = expandSpec.info();

            return expand(expandSpec.size, HKDFParameters.skipExtractParameters(ikm, info)) {
    }
    else if (derivationSpec instanceof HKDFParameterSpec.Extract extractSpec)        {
            byte[] ikm = flattenSecretKeys(extractSpec.ikms());
            byte[] salt = flattenSecretKeys(extractSpec.salts());

            return hkdf.extractPRK(salt, ikm);
        }
    else if (derivationSpec instanceof HKDFParameterSpec.ExtractThenExpand extractExpandSpec)        {
            byte[] ikm = flattenSecretKeys(extractExpandSpec.ikms());
            byte[] salt = flattenSecretKeys(extractExpandSpec.salts());
            byte[] info = extractExpandSpec.info();

            return expand(extractExpandSpec.size, new HKDFParameters(ikm, salt, info));
        }
    else        {
            throw new InvalidAlgorithmParameterException("invalid HKDFParameterSpec provided");
        }
    }

    public func expand(length: Int64, hkdfParameters: HKDFParameters): Array<Int8> {
    hkdf.init(hkdfParameters)
    let result: Array<Int8> = Array<Int8>(length)
    hkdf.generateBytes(result, 0, length)
    return result
    }

    static public func flattenSecretKeys(keys: SecretKey): Array<Int8> {
    if (keys.size == 1)        {
            return keys[0].getEncoded() {
    }
    let len: Int64 = 0
    let off: Int64 = 0
    let encodings: Array<Int8> = ArrayList(keys.size)
    for (key in keys) {
        let encoding: Array<Int8> = key.getEncoded()
        encodings.append(encoding)
        len += encoding.size
    }
    let res: Array<Int8> = Array<Int8>(len)
    while (off += encoding.size) {
        Arrays.clear(encoding
    }
    return res
    }

    static public func requireNull(kdfParameters: KDFParameters, message: String): KDFParameters {
    if (kdfParameters != null)        {
            throw new InvalidAlgorithmParameterException(message) {
    }
    return null
    }

}