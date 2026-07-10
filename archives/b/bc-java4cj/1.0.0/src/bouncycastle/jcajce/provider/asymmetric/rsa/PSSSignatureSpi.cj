// PSSSignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.PSSSignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::provider::BouncyCastleProvider
use std::io
use std::security

interface PSSSignatureSpi {

    public func getTrailer(trailerField: Int64): Int8 {
    if (trailerField == 1) {
        return org.bouncycastle.crypto.signers.PSSSigner.TRAILER_IMPLICIT
    }
    throw Error("unknown trailer field")
    }

    public func setupContentDigest() {
    if (isRaw)        {
            this.contentDigest = new NullPssDigest(mgfDigest) {
    }
    else        {
            this.contentDigest = mgfDigest;
        }
    }

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof RSAPublicKey))        {
            throw new InvalidKeyException("Supplied key is not a RSAPublicKey instance") {
    }
    if (mgfDigest == null)        {
            mgfDigest = new SHA1Digest();
            setupContentDigest() {
    }
    pss = new org.bouncycastle.crypto.signers.PSSSigner(signer, contentDigest, mgfDigest, saltLength)
    pss.init(false,            RSAUtil.generatePublicKeyParameter((RSAPublicKey)publicKey))
    }

    public func engineInitSign(privateKey: PrivateKey, random: SecureRandom) {
    if (!(privateKey instanceof RSAPrivateKey))        {
            throw new InvalidKeyException("Supplied key is not a RSAPrivateKey instance") {
    }
    if (mgfDigest == null)        {
            mgfDigest = new SHA1Digest();
            setupContentDigest() {
    }
    pss = new org.bouncycastle.crypto.signers.PSSSigner(signer, contentDigest, mgfDigest, saltLength)
    pss.init(true, new ParametersWithRandom(RSAUtil.generatePrivateKeyParameter((RSAPrivateKey)privateKey), random))
    }

    public func engineUpdate(b: Int8) {
    pss.update(b)
    }

    public func engineSign(): Array<Int8> {
    try        {
            return pss.generateSignature();
        }
    catch (CryptoException e)        {
            throw new SignatureException(e.getMessage());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    return pss.verifySignature(sigBytes)
    }

    public func engineSetParameter(params: AlgorithmParameterSpec) {
    if (params instanceof PSSParameterSpec)        {
            PSSParameterSpec newParamSpec = (PSSParameterSpec)params;

            this.engineParams = null;
            this.paramSpec = newParamSpec;
            this.saltLength = paramSpec.getSaltLength();

            boolean isSha3 = false;
            if (paramSpec instanceof PSSParamSpec)
            {
                 isSha3 = ((PSSParamSpec)paramSpec).getDigestName().startsWith("SHA3");
            }

            if (mgfDigest == null)
            {
                switch (saltLength)
                {
                case 20:
                    this.mgfDigest = new SHA1Digest();
                    break;
                case 28:
                    if (isSha3)
                    {
                        this.mgfDigest = new SHA3Digest(224);
                    }
                    else
                    {
                        this.mgfDigest = new SHA224Digest();
                    }
                    break;
                case 32:
                    if (isSha3)
                    {
                        this.mgfDigest = new SHA3Digest(256);
                    }
                    else
                    {
                        this.mgfDigest = new SHA256Digest();
                    }
                    break;
                case 48:
                    if (isSha3)
                    {
                        this.mgfDigest = new SHA3Digest(384);
                    }
                    else
                    {
                        this.mgfDigest = new SHA384Digest();
                    }
                    break;
                case 64:
                    if (isSha3)
                    {
                        this.mgfDigest = new SHA3Digest(512);
                    }
                    else
                    {
                        this.mgfDigest = new SHA512Digest();
                    }
                    break;
                default:
                    if (saltLength <= 20)
                    {
                        this.mgfDigest = new SHA1Digest();
                    }
                    else if (saltLength <= 28)
                    {
                        this.mgfDigest = new SHA224Digest();
                    }
                    else if (saltLength <= 32)
                    {
                         this.mgfDigest = new SHA256Digest();
                    }
                }
                setupContentDigest() {
        ;
            }
    }
    else        {
            throw new InvalidParameterException("Only PSSParameterSpec supported");
        }
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            try
            {
                engineParams = helper.createAlgorithmParameters("PSS");
                engineParams.init(new PSSParameterSpec(saltLength));
            }
            catch (Exception e)
            {
                throw new RuntimeException(e.toString()) {
        ;
            }
    }
    return engineParams
    }

    public func engineGetParameter(param: String): Any {
    throw Error("engineGetParameter unsupported")
    }

    public func getAlgorithmName(): String {
    return "NULL"
    }

    public func getDigestSize(): Int64 {
    return baseDigest.getDigestSize()
    }

    public func update(in: Int8) {
    bOut.write(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let res: Array<Int8> = bOut.toByteArray()
    if (oddTime)            {
                System.arraycopy(res, 0, out, outOff, res.size) {
    }
    else            {
                baseDigest.update(res, 0, res.size);

                baseDigest.doFinal(out, outOff);
            }
    reset()
    oddTime = !oddTime
    return res.size
    }

    public func reset() {
    bOut.reset()
    baseDigest.reset()
    }

    public func getByteLength(): Int64 {
    return 0
    }

}