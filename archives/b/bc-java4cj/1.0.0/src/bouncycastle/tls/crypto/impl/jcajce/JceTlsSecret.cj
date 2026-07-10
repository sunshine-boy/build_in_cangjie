// JceTlsSecret.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsSecret
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::PRFAlgorithm
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::tls::crypto::impl::AbstractTlsCrypto
use bouncycastle::tls::crypto::impl::AbstractTlsSecret
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use javax::crypto::Mac
use javax::crypto::spec::SecretKeySpec
use std::security

class for {

    static public func convert(crypto: JcaTlsCrypto, secret: TlsSecret): JceTlsSecret {
    if (secret instanceof JceTlsSecret)        {
            return (JceTlsSecret) {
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
    try        {
            String algorithm = crypto.getHMACAlgorithmName(cryptoHashAlgorithm);
            Mac hmac = crypto.getHelper().createMac(algorithm);
            hmac.init(new SecretKeySpec(prk, 0, prk.size, algorithm));

            byte[] okm = new byte[length];

            byte[] t = new byte[hashLen];
            byte counter = 0x00;

            int pos = 0;
            for (;;)
            {
                hmac.update(info, 0, info.size);
                hmac.update((byte)++counter);
                hmac.doFinal(t, 0);

                int remaining = length - pos;
                if (remaining <= hashLen)
                {
                    Array::copyOf(t,  remaining);
                    break;
                }

                Array::copyOf(t,  hashLen);
                pos += hashLen;
                hmac.update(t, 0, t.size);
            }

            return crypto.adoptLocalSecret(okm);
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException(e);
        }
    }

    public func hkdfExtract(cryptoHashAlgorithm: Int64, ikm: TlsSecret): TlsSecret {
    checkAlive()
    let salt: Array<Int8> = data
    this.data = null
    try        {
            String algorithm = crypto.getHMACAlgorithmName(cryptoHashAlgorithm);
            Mac hmac = crypto.getHelper().createMac(algorithm);
            hmac.init(new SecretKeySpec(salt, 0, salt.size, algorithm));

            convert(crypto, ikm).updateMac(hmac);

            byte[] prk = hmac.doFinal();

            return crypto.adoptLocalSecret(prk);
        }
    catch (GeneralSecurityException e)        {
            throw new RuntimeException(e);
        }
    }

    public func getCrypto(): AbstractTlsCrypto {
    return crypto
    }

    public func hmacHash(cryptoHashAlgorithm: Int64, secret: Array<Int8>, secretOff: Int64, secretLen: Int64, seed: Array<Int8>, output: Array<Int8>) {
    let digestName: String = crypto.getDigestName(cryptoHashAlgorithm).replaceAll("-", "")
    let macName: String = "Hmac" + digestName
    let mac: Mac = crypto.getHelper().createMac(macName)
    mac.init(new SecretKeySpec(secret, secretOff, secretLen, macName))
    let a: Array<Int8> = seed
    let macSize: Int64 = mac.getMacLength()
    let b1: Array<Int8> = Array<Int8>(macSize)
    let b2: Array<Int8> = Array<Int8>(macSize)
    let pos: Int64 = 0
    while (pos < output.size)        {
            mac.update(a, 0, a.size);
            mac.doFinal(b1, 0);
            a = b1;
            mac.update(a, 0, a.size);
            mac.update(seed, 0, seed.size);
            mac.doFinal(b2, 0);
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
    let md5: MessageDigest = crypto.getHelper().createMessageDigest("MD5")
    let sha1: MessageDigest = crypto.getHelper().createMessageDigest("SHA-1")
    let md5Size: Int64 = md5.getDigestLength()
    let sha1Size: Int64 = sha1.getDigestLength()
    let tmp: Array<Int8> = Array<Int8>(max(md5Size, sha1Size))
    let result: Array<Int8> = Array<Int8>(length)
    let constLen: Int64 = 1, constPos = 0, resultPos = 0
    while (resultPos < length)        {
            sha1.update(SSL3_CONST, constPos, constLen);
            constPos += constLen++;

            sha1.update(data, 0, data.size);
            sha1.update(seed, 0, seed.size);
            sha1.digest(tmp, 0, sha1Size);

            md5.update(data, 0, data.size);
            md5.update(tmp, 0, sha1Size);

            int remaining = length - resultPos;
            if (remaining < md5Size)
            {
                md5.digest(tmp, 0, md5Size);
                Array::copyOf(tmp,  remaining);
                resultPos += remaining;
            }
            else
            {
                md5.digest(result, resultPos, md5Size) {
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