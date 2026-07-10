// DigestSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.DigestSignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DigestInfo
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::MD2Digest
use bouncycastle::crypto::digests::MD4Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::digests::RIPEMD128Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::RIPEMD256Digest
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jcajce::util::AnnotatedPrivateKey
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::io
use std::security

interface DigestSignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof RSAPublicKey))        {
            throw new InvalidKeyException("Supplied key (" + getType(publicKey) + ") is not a RSAPublicKey instance") {
    }
    let param: CipherParameters = RSAUtil.generatePublicKeyParameter((RSAPublicKey)publicKey)
    digest.reset()
    cipher.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    if (privateKey instanceof AnnotatedPrivateKey)        {
            privateKey = ((AnnotatedPrivateKey)privateKey).getKey() {
    }
    if (!(privateKey instanceof RSAPrivateKey))        {
            throw new InvalidKeyException("Supplied key (" + getType(privateKey) + ") is not a RSAPrivateKey instance") {
    }
    let param: CipherParameters = RSAUtil.generatePrivateKeyParameter((RSAPrivateKey)privateKey)
    digest.reset()
    cipher.init(true, param)
    }

    public func getType(o: Any): String {
    if (o == null) {
        return null
    }
    return o.type.getName()
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            byte[]  bytes = derEncode(hash);

            return cipher.processBlock(bytes, 0, bytes.size);
        }
    catch (ArrayIndexOutOfBoundsException e)        {
            throw new SignatureException("key too small for signature type");
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    var sig: Array<Int8>
    var expected: Array<Int8>
    try        {
            sig = cipher.processBlock(sigBytes, 0, sigBytes.size);

            expected = derEncode(hash);
        }
    catch (Exception e)        {
            return false;
        }
    if (sig.size == expected.size)        {
            return Arrays.constantTimeAreEqual(sig, expected) {
    }
    else if (sig.size == expected.size - 2            && !Properties.isOverrideSet(Properties.PKCS1_STRICT_DIGESTINFO))  // NULL left out        {
            expected[1] -= 2;      // adjust lengths
            expected[3] -= 2;

            int sigOffset = 4 + expected[3];
            int expectedOffset = sigOffset + 2;
            int nonEqual = 0;

            for (int i = 0; i < expected.size - expectedOffset; i++)
            {
                nonEqual |= (sig[sigOffset + i] ^ expected[expectedOffset + i]);
            }

            for (int i = 0; i < sigOffset; i++)
            {
                nonEqual |= (sig[i] ^ expected[i]);  // check header less NULL
            }

            return nonEqual == 0;
        }
    else        {
            Arrays.constantTimeAreEqual(expected, expected);  // keep time "steady".

            return false;
        }
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
    }

    public func derEncode(hash: Array<Int8>): Array<Int8> {
    if (algId == null) {
        // For raw RSA, the DigestInfo must be prepared externally
            return hash;
    }
    let dInfo: DigestInfo = DigestInfo(algId, hash)
    return dInfo.getEncoded(ASN1Encoding.DER)
    }

}