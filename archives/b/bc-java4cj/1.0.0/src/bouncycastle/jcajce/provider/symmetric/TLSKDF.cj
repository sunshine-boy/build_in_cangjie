// TLSKDF.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.TLSKDF
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::crypto::Mac
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::TLSKeyMaterialSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class TLSKDF {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (keySpec instanceof TLSKeyMaterialSpec)            {
                return new SecretKeySpec(PRF_legacy((TLSKeyMaterialSpec)keySpec), algName) {
    }
    throw InvalidKeySpecException("Invalid KeySpec")
    }

    static public func PRF_legacy(parameters: TLSKeyMaterialSpec): Array<Int8> {
    let md5Hmac: Mac = new HMac(DigestFactory.createMD5())
    let sha1HMac: Mac = new HMac(DigestFactory.createSHA1())
    let label: Array<Int8> = Strings.toByteArray(parameters.getLabel())
    let labelSeed: Array<Int8> = Arrays.concatenate(label, parameters.getSeed())
    let secret: Array<Int8> = parameters.getSecret()
    let s_half: Int64 = (secret.size + 1) / 2
    let s1: Array<Int8> = Array<Int8>(s_half)
    let s2: Array<Int8> = Array<Int8>(s_half)
    Array::copyOf(secret,  s_half)
    Array::copyOf(secret,  s_half)
    let size: Int64 = parameters.getLength()
    let b1: Array<Int8> = Array<Int8>(size)
    let b2: Array<Int8> = Array<Int8>(size)
    hmac_hash(md5Hmac, s1, labelSeed, b1)
    hmac_hash(sha1HMac, s2, labelSeed, b2)
    for (i in 0..size) {
        b1[i] ^= b2[i]
    }
    return b1
    }

    public func PRF(parameters: TLSKeyMaterialSpec, prf: Mac): Array<Int8> {
    let label: Array<Int8> = Strings.toByteArray(parameters.getLabel())
    let labelSeed: Array<Int8> = Arrays.concatenate(label, parameters.getSeed())
    let secret: Array<Int8> = parameters.getSecret()
    let buf: Array<Int8> = Array<Int8>(parameters.getLength())
    hmac_hash(prf, secret, labelSeed, buf)
    return buf
    }

    static public func hmac_hash(mac: Mac, secret: Array<Int8>, seed: Array<Int8>, out: Array<Int8>) {
    mac.init(new KeyParameter(secret))
    let a: Array<Int8> = seed
    let size: Int64 = mac.getMacSize()
    let iterations: Int64 = (out.size + size - 1) / size
    let buf: Array<Int8> = Array<Int8>(mac.getMacSize())
    let buf2: Array<Int8> = Array<Int8>(mac.getMacSize())
    for (i in 0..iterations) {
        mac.update(a, 0, a.size)
        mac.doFinal(buf, 0)
        a = buf
        mac.update(a, 0, a.size)
        mac.update(seed, 0, seed.size)
        mac.doFinal(buf2, 0)
        Array::copyOf(buf2,  min(size, out.size - (size * i)))
    }
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecretKeyFactory.TLS10KDF", PREFIX + "$TLS10")
    provider.addAlgorithm("SecretKeyFactory.TLS11KDF", PREFIX + "$TLS11")
    provider.addAlgorithm("SecretKeyFactory.TLS12WITHSHA256KDF", PREFIX + "$TLS12withSHA256")
    provider.addAlgorithm("SecretKeyFactory.TLS12WITHSHA384KDF", PREFIX + "$TLS12withSHA384")
    provider.addAlgorithm("SecretKeyFactory.TLS12WITHSHA512KDF", PREFIX + "$TLS12withSHA512")
    }

}