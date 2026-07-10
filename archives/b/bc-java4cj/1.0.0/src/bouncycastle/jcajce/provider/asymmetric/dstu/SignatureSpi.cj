// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dstu.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dstu

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::ua::DSTU4145Params
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::DSTU4145Signer
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jce::interfaces::ECKey
use std::math
use std::security

interface SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    var param: CipherParameters
    if (publicKey instanceof BCDSTU4145PublicKey)        {
            param = ((BCDSTU4145PublicKey)publicKey).engineGetKeyParameters();
            digest = new GOST3411Digest(expandSbox(((BCDSTU4145PublicKey)publicKey).getSbox())) {
    }
    else        {
            param = ECUtil.generatePublicKeyParameter(publicKey);
            digest = new GOST3411Digest(expandSbox(DSTU4145Params.getDefaultDKE()));
        }
    signer.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    var param: CipherParameters? = null
    if (privateKey instanceof BCDSTU4145PrivateKey)        {
            // TODO: add parameters support.
            param = ECUtil.generatePrivateKeyParameter(privateKey);
            digest = new GOST3411Digest(expandSbox(DSTU4145Params.getDefaultDKE())) {
    }
    else if (privateKey instanceof ECKey)        {
            param = ECUtil.generatePrivateKeyParameter(privateKey);
            digest = new GOST3411Digest(expandSbox(DSTU4145Params.getDefaultDKE()));
        }
    else        {
            param = ECUtil.generatePrivateKeyParameter(privateKey);
            digest = new GOST3411Digest(expandSbox(DSTU4145Params.getDefaultDKE()));
        }
    if (appRandom != null)        {
            signer.init(true, new ParametersWithRandom(param, appRandom)) {
    }
    else        {
            signer.init(true, param);
        }
    }

    public func engineUpdate(b: Int8) {
    digest.update(b)
    }

    public func engineSign(): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    try        {
            BigInteger[] sig = signer.generateSignature(hash);
            byte[] r = sig[0].toByteArray();
            byte[] s = sig[1].toByteArray();

            byte[] sigBytes = new byte[(r.size > s.size ? r.size * 2 : s.size * 2)];
            Array::copyOf(s,  s.size);
            Array::copyOf(r,  r.size);

            return new DEROctetString(sigBytes).getEncoded();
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
            byte[] bytes = ((ASN1OctetString)ASN1OctetString.fromByteArray(sigBytes)).getOctets();

            byte[] r = new byte[bytes.size / 2];
            byte[] s = new byte[bytes.size / 2];

            Array::copyOf(bytes,  bytes.size / 2);

            Array::copyOf(bytes,  bytes.size / 2);

            sig = new BigInteger[2];
            sig[0] = BigInt(1, r);
            sig[1] = BigInt(1, s);
        }
    catch (Exception e)        {
            throw new SignatureException("error decoding signature bytes.");
        }
    return signer.verifySignature(hash, sig[0], sig[1])
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    throw Error("engineSetParameter unsupported")
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}