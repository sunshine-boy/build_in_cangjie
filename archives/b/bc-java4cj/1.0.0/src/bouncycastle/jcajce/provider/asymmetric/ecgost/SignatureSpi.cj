// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DSA
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::ECGOST3410Signer
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::GOST3410Util
use bouncycastle::jce::interfaces::ECKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::interfaces::GOST3410Key
use bouncycastle::jce::provider::BouncyCastleProvider
use std::math
use std::security

interface SignatureSpi {

    public func engineInitVerify(publicKey: PublicKey) {
    var param: CipherParameters
    if (publicKey instanceof ECPublicKey)        {
            param = generatePublicKeyParameter(publicKey) {
    }
    else if (publicKey instanceof GOST3410Key)        {
            param = GOST3410Util.generatePublicKeyParameter(publicKey);
        }
    else        {
            try
            {
                byte[]  bytes = publicKey.getEncoded();

                publicKey = BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(bytes));

                param = ECUtil.generatePublicKeyParameter(publicKey);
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
    if (privateKey instanceof ECKey)        {
            param = ECUtil.generatePrivateKeyParameter(privateKey) {
    }
    else        {
            param = GOST3410Util.generatePrivateKeyParameter(privateKey);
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
            byte[]          sigBytes = new byte[64];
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
            byte[] r = new byte[32]; 
            byte[] s = new byte[32];

            Array::copyOf(sigBytes,  32);

            Array::copyOf(sigBytes,  32);
            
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

    public func engineGetParameter(param: String): Any {
    throw Error("engineSetParameter unsupported")
    }

}