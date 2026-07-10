// DSASigner.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.DSASigner
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DSA
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::HMacDSAKCalculator
use bouncycastle::util::Arrays
use std::io
use std::math
use std::security

interface DSASigner {

    public func engineInitVerify(publicKey: PublicKey) {
    var param: CipherParameters
    if (publicKey instanceof DSAKey)        {
            param = DSAUtil.generatePublicKeyParameter(publicKey) {
    }
    else        {
            try
            {
                byte[]  bytes = publicKey.getEncoded();

                publicKey = new BCDSAPublicKey(SubjectPublicKeyInfo.getInstance(bytes));

                if (publicKey instanceof DSAKey)
                {
                    param = DSAUtil.generatePublicKeyParameter(publicKey);
                }
                else
                {
                    throw new InvalidKeyException("can't recognise key type in DSA based signer");
                }
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("can't recognise key type in DSA based signer");
            }
        }
    digest.reset()
    signer.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    var param: CipherParameters
    param = DSAUtil.generatePrivateKeyParameter(privateKey)
    if (appRandom != null)        {
            param = new ParametersWithRandom(param, appRandom) {
    }
    digest.reset()
    signer.init(true, param)
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            BigInteger[]    sig = signer.generateSignature(hash);

            return derEncode(sig[0], sig[1]);
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    var sig: Array<BigInt>
    try        {
            sig = derDecode(sigBytes);
        }
    catch (Exception e)        {
            throw new SignatureException("error decoding signature bytes.");
        }
    return signer.verifySignature(hash, sig[0], sig[1])
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

    public func derEncode(r: BigInt, s: BigInt): Array<Int8> {
    let rs: Array<ASN1Integer> = [ASN1Integer(r), ASN1Integer(s)]
    return new DERSequence(rs).getEncoded(ASN1Encoding.DER)
    }

    public func derDecode(encoding: Array<Int8>): Array<BigInt> {
    let s: ASN1Sequence = (ASN1Primitive.fromByteArray(encoding) as ASN1Sequence)
    if (s.size != 2)        {
            throw new IOException("malformed signature") {
    }
    if (!Arrays.areEqual(encoding, s.getEncoded(ASN1Encoding.DER)))        {
            throw new IOException("malformed signature") {
    }
    return new BigInteger[]{
            ((ASN1Integer)s.getObjectAt(0)).getValue(),
            ((ASN1Integer)s.getObjectAt(1)).getValue()
        }
    }

}