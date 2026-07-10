// BcTlsSecret.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSecret
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::tls::PRFAlgorithm
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::tls::crypto::impl::AbstractTlsCrypto
use bouncycastle::tls::crypto::impl::AbstractTlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class for {

    static public func convert(crypto: BcTlsCrypto, secret: TlsSecret): BcTlsSecret {
    if (secret instanceof BcTlsSecret)        {
            return (BcTlsSecret) {
        secret
    }
    if (secret instanceof AbstractTlsSecret)        {
            AbstractTlsSecret abstractTlsSecret = (AbstractTlsSecret)secret;

            return crypto.adoptLocalSecret(copyData(abstractTlsSecret)) {
    }
    throw new IllegalArgumentException("unrecognized TlsSecret - cannot copy data: " + secret.type.getName())
    }

    static public func generateSSL3Constants(): Array<Int8> {
    let n: Int64 = 15
    let result: Array<Int8> = Array<Int8>(n * (n + 1) / 2)
    let pos: Int64 = 0
    for (i in 0..n) {
        let b: Int8 = ('A' + i).toInt8()
        for (j in 0..= i) {
            result[pos++] = b
        }
    }
    return result
    }

    public func deriveUsingPRF(prfAlgorithm: Int64, label: String, seed: Array<Int8>, length: Int64): TlsSecret {
    checkAlive()
    try        {
            switch (prfAlgorithm)
            {
            case PRFAlgorithm.tls13_hkdf_sha256:
                return TlsCryptoUtils.hkdfExpandLabel(this, CryptoHashAlgorithm.sha256, label, seed, length);
            case PRFAlgorithm.tls13_hkdf_sha384:
                return TlsCryptoUtils.hkdfExpandLabel(this, CryptoHashAlgorithm.sha384, label, seed, length);
            case PRFAlgorithm.tls13_hkdf_sm3:
                return TlsCryptoUtils.hkdfExpandLabel(this, CryptoHashAlgorithm.sm3, label, seed, length);
            default:
                return crypto.adoptLocalSecret(prf(prfAlgorithm, label, seed, length));
            }
        }
    catch (Exception e)        {
            throw new RuntimeException(e);
        }
    }

    public func hkdfExpand(cryptoHashAlgorithm: Int64, info: Array<Int8>, length: Int64): TlsSecret {
    if (length < 1)        {
            return crypto.adoptLocalSecret(TlsUtils.EMPTY_BYTES) {
    }
    let hashLen: Int64 = TlsCryptoUtils.getHashOutputSize(cryptoHashAlgorithm)
    if (length > (255 * hashLen))        {
            throw new IllegalArgumentException("'length' must be <= 255 * (output size of 'hashAlgorithm')") {
    }
    checkAlive()
    let prk: Array<Int8> = data
    let hmac: HMac = new HMac(crypto.createDigest(cryptoHashAlgorithm))
    hmac.init(new KeyParameter(prk))
    let okm: Array<Int8> = Array<Int8>(length)
    let t: Array<Int8> = Array<Int8>(hashLen)
    let counter: Int8 = 0x00
    let pos: Int64 = 0
    while ()        {
            hmac.update(info, 0, info.size)) {
        ++counter);            hmac.doFinal(t, 0);            int remaining = length - pos;            if (remaining <= hashLen)            {
                Array::copyOf(t,  remaining);
                break;
            }
        Array::copyOf(t,  hashLen);            pos += hashLen;            hmac.update(t, 0, t.size)
        hmac.update((byte
    }
    return crypto.adoptLocalSecret(okm)
    }

    public func hkdfExtract(cryptoHashAlgorithm: Int64, ikm: TlsSecret): TlsSecret {
    checkAlive()
    let salt: Array<Int8> = data
    this.data = null
    let hmac: HMac = new HMac(crypto.createDigest(cryptoHashAlgorithm))
    hmac.init(new KeyParameter(salt))
    convert(crypto, ikm).updateMac(hmac)
    let prk: Array<Int8> = Array<Int8>(hmac.getMacSize())
    hmac.doFinal(prk, 0)
    return crypto.adoptLocalSecret(prk)
    }

    public func getCrypto(): AbstractTlsCrypto {
    return crypto
    }

    public func hmacHash(cryptoHashAlgorithm: Int64, secret: Array<Int8>, secretOff: Int64, secretLen: Int64, seed: Array<Int8>, output: Array<Int8>) {
    let digest: Digest = crypto.createDigest(cryptoHashAlgorithm)
    let hmac: HMac = HMac(digest)
    hmac.init(new KeyParameter(secret, secretOff, secretLen))
    let a: Array<Int8> = seed
    let macSize: Int64 = hmac.getMacSize()
    let b1: Array<Int8> = Array<Int8>(macSize)
    let b2: Array<Int8> = Array<Int8>(macSize)
    let pos: Int64 = 0
    while (pos < output.size)        {
            hmac.update(a, 0, a.size);
            hmac.doFinal(b1, 0);
            a = b1;
            hmac.update(a, 0, a.size);
            hmac.update(seed, 0, seed.size);
            hmac.doFinal(b2, 0);
            Array::copyOf(b2,  min(macSize, output.size - pos)) {
        pos += macSize
    }
    }

    public func prf(prfAlgorithm: Int64, label: String, seed: Array<Int8>, length: Int64): Array<Int8> {
    if (PRFAlgorithm.ssl_prf_legacy == prfAlgorithm)        {
            return prf_SSL(seed, length) {
    }
    let labelSeed: Array<Int8> = Arrays.concatenate(Strings.toByteArray(label), seed)
    if (PRFAlgorithm.tls_prf_legacy == prfAlgorithm)        {
            return prf_1_0(labelSeed, length) {
    }
    return prf_1_2(prfAlgorithm, labelSeed, length)
    }

    public func prf_SSL(seed: Array<Int8>, length: Int64): Array<Int8> {
    let md5: Digest = crypto.createDigest(CryptoHashAlgorithm.md5)
    let sha1: Digest = crypto.createDigest(CryptoHashAlgorithm.sha1)
    let md5Size: Int64 = md5.getDigestSize()
    let sha1Size: Int64 = sha1.getDigestSize()
    let tmp: Array<Int8> = Array<Int8>(max(md5Size, sha1Size))
    let result: Array<Int8> = Array<Int8>(length)
    let constLen: Int64 = 1, constPos = 0, resultPos = 0
    while (resultPos < length)        {
            sha1.update(SSL3_CONST, constPos, constLen);
            constPos += constLen++;

            sha1.update(data, 0, data.size);
            sha1.update(seed, 0, seed.size);
            sha1.doFinal(tmp, 0);

            md5.update(data, 0, data.size);
            md5.update(tmp, 0, sha1Size);

            int remaining = length - resultPos;
            if (remaining < md5Size)
            {
                md5.doFinal(tmp, 0);
                Array::copyOf(tmp,  remaining);
                resultPos += remaining;
            }
            else
            {
                md5.doFinal(result, resultPos) {
        resultPos += md5Size
        }
    }
    return result
    }

    public func prf_1_0(labelSeed: Array<Int8>, length: Int64): Array<Int8> {
    let s_half: Int64 = (data.size + 1) / 2
    let b1: Array<Int8> = Array<Int8>(length)
    hmacHash(CryptoHashAlgorithm.md5, data, 0, s_half, labelSeed, b1)
    let b2: Array<Int8> = Array<Int8>(length)
    hmacHash(CryptoHashAlgorithm.sha1, data, data.size - s_half, s_half, labelSeed, b2)
    for (i in 0..length) {
        b1[i] ^= b2[i]
    }
    return b1
    }

    public func prf_1_2(prfAlgorithm: Int64, labelSeed: Array<Int8>, length: Int64): Array<Int8> {
    let cryptoHashAlgorithm: Int64 = TlsCryptoUtils.getHashForPRF(prfAlgorithm)
    let result: Array<Int8> = Array<Int8>(length)
    hmacHash(cryptoHashAlgorithm, data, 0, data.size, labelSeed, result)
    return result
    }

    public func updateMac(mac: Mac) {
    checkAlive()
    mac.update(data, 0, data.size)
    }

}