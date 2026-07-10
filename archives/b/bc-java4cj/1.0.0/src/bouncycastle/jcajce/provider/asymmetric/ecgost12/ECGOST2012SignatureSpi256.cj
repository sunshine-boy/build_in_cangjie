// ECGOST2012SignatureSpi256.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost12.ECGOST2012SignatureSpi256
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost12

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::GOST3411_2012_256Digest
use bouncycastle::crypto::digests::NullDigest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::ECGOST3410Signer
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jce::interfaces::ECKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use std::math
use std::security

interface ECGOST2012SignatureSpi256 {

    public func engineInitVerify(publicKey: PublicKey) {
    var param: ECKeyParameters
    if (publicKey instanceof ECPublicKey)        {
            param = (ECKeyParameters)generatePublicKeyParameter(publicKey) {
    }
    else        {
            try
            {
                byte[]  bytes = publicKey.getEncoded();

                publicKey = BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(bytes));

                param = (ECKeyParameters)ECUtil.generatePublicKeyParameter(publicKey);
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("cannot recognise key type in ECGOST-2012-256 signer");
            }
        }
    if (param.getParameters().getN().bitLength() > 256)        {
            throw new InvalidKeyException("key out of range for ECGOST-2012-256") {
    }
    digest.reset()
    signer.init(false, param)
    }

    public func engineInitSign(privateKey: PrivateKey) {
    var param: ECKeyParameters
    if (privateKey instanceof ECKey)        {
            param = (ECKeyParameters)ECUtil.generatePrivateKeyParameter(privateKey) {
    }
    else        {
            throw new InvalidKeyException("cannot recognise key type in ECGOST-2012-256 signer");
        }
    if (param.getParameters().getN().bitLength() > 256)        {
            throw new InvalidKeyException("key out of range for ECGOST-2012-256") {
    }
    digest.reset()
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
            byte[]          sigBytes = new byte[size];
            BigInteger[]    sig = signer.generateSignature(hash);
            byte[]          r = sig[0].toByteArray();
            byte[]          s = sig[1].toByteArray();

            if (s[0] != 0)
            {
                Array::copyOf(s,  s.size);
            }
            else
            {
                Array::copyOf(s,  s.size - 1);
            }
            
            if (r[0] != 0)
            {
                Array::copyOf(r,  r.size);
            }
            else
            {
                Array::copyOf(r,  r.size - 1);
            }

            return sigBytes;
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
            byte[] r = new byte[halfSize];
            byte[] s = new byte[halfSize];

            Array::copyOf(sigBytes,  halfSize);

            Array::copyOf(sigBytes,  halfSize);
            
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