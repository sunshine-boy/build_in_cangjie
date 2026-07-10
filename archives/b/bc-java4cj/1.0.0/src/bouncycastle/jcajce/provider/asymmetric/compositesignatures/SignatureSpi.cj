// SignatureSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.SignatureSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::compositesignatures

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::spec::CompositeSignatureSpec
use bouncycastle::jcajce::spec::ContextParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

interface for {

    public func engineInitVerify(publicKey: PublicKey) {
    if (!(publicKey instanceof CompositePublicKey))        {
            throw new InvalidKeyException("public key is not composite") {
    }
    this.compositeKey = publicKey
    let compositePublicKey: CompositePublicKey = (this.compositeKey as CompositePublicKey)
    if (this.algorithm != null)        {
            if (!compositePublicKey.getAlgorithmIdentifier().getAlgorithm().equals(this.algorithm))
            {
                throw new InvalidKeyException("provided composite public key cannot be used with the composite signature algorithm") {
        ;
            }
    }
    else        {
            ASN1ObjectIdentifier sigAlgorithm = SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()).getAlgorithm().getAlgorithm();

            this.algorithm = sigAlgorithm;
            this.baseDigest = CompositeIndex.getDigest(sigAlgorithm);
            this.preHashDigest = isPrehash ? new NullDigest(baseDigest.getDigestSize()) : baseDigest;
            this.domain = domainSeparators[sigAlgorithm];
            this.algs = CompositeIndex.getPairing(sigAlgorithm);
            this.componentSignatures = new Signature[algs.size];
        }
    createComponentSignatures(compositePublicKey.getPublicKeys(), compositePublicKey.getProviders())
    sigInitVerify()
    }

    public func sigInitVerify() {
    let compositePublicKey: CompositePublicKey = (this.compositeKey as CompositePublicKey)
    for (i in 0..this.componentSignatures.size) {
        this.componentSignatures[i].initVerify(compositePublicKey.getPublicKeys().get(i))
    }
    this.unprimed = true
    }

    public func engineInitSign(privateKey: PrivateKey) {
    if (!(privateKey instanceof CompositePrivateKey))        {
            throw new InvalidKeyException("Private key is not composite.") {
    }
    this.compositeKey = privateKey
    let compositePrivateKey: CompositePrivateKey = (privateKey as CompositePrivateKey)
    if (this.algorithm != null)        {
            if (!compositePrivateKey.getAlgorithmIdentifier().getAlgorithm().equals(this.algorithm))
            {
                throw new InvalidKeyException("provided composite public key cannot be used with the composite signature algorithm") {
        ;
            }
    }
    else        {
            ASN1ObjectIdentifier sigAlgorithm = compositePrivateKey.getAlgorithmIdentifier().getAlgorithm();

            this.algorithm = sigAlgorithm;
            this.baseDigest = CompositeIndex.getDigest(sigAlgorithm);
            this.preHashDigest = isPrehash ? new NullDigest(baseDigest.getDigestSize()) : baseDigest;
            this.domain = domainSeparators[sigAlgorithm];
            this.algs = CompositeIndex.getPairing(sigAlgorithm);
            this.componentSignatures = new Signature[algs.size];
        }
    createComponentSignatures(compositePrivateKey.getPrivateKeys(), compositePrivateKey.getProviders())
    sigInitSign()
    }

    public func createComponentSignatures(keys: Array, providers: Provider) {
    try        {
            if (providers == null)
            {
                for (int i = 0; i != componentSignatures.size; i++)
                {
                    componentSignatures[i] = getDefaultSignature(algs[i], keys[i]);
                }
            }
            else
            {
                for (int i = 0; i != componentSignatures.size; i++)
                {
                    Provider prov = providers[i];
                    if (prov == null)
                    {
                        componentSignatures[i] = getDefaultSignature(algs[i], keys[i]);
                    }
                    else
                    {
                        componentSignatures[i] = Signature(algs[i], providers[i]);
                    }
                }
            }
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func getDefaultSignature(alg: String, key: Any): Signature {
    if (key instanceof BCKey)        {
            return helper.createSignature(alg) {
    }
    else        {
            return Signature(alg);
        }
    }

    public func sigInitSign() {
    let compositePrivateKey: CompositePrivateKey = (this.compositeKey as CompositePrivateKey)
    //for each component signature run initVerify with the corresponding private key.
    ate key.        for (int i = 0; i < this.componentSignatures.size; i++)        {
            this.componentSignatures[i].initSign(compositePrivateKey.getPrivateKeys().get(i));
        }
    this.unprimed = true
    }

    public func baseSigInit() {
    try        {
            componentSignatures[0].setParameter(new ContextParameterSpec(domain));
            AlgorithmParameterSpec pssSpec = algorithmsParameterSpecs[this.algorithm];
            if (pssSpec != null)
            {
                componentSignatures[1].setParameter(pssSpec);
            }
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw Exceptions.illegalStateException("unable to set context on ML-DSA", e);
        }
    this.unprimed = false
    }

    public func engineUpdate(b: Int8) {
    if (unprimed)        {
            baseSigInit() {
    }
    if (preHashDigest != null)        {
            preHashDigest.update(b) {
    }
    else        {
            for (int i = 0; i < this.componentSignatures.size; i++)
            {
                Signature componentSig = this.componentSignatures[i];

                componentSig.update(b);
            }
        }
    }

    public func engineSign(): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(32)
    random.nextBytes(r)
    // Secure random generator
    if (preHashDigest != null)        {
            processPreHashedMessage(null) {
    }
    let mldsaSig: Array<Int8> = this.componentSignatures[0].sign()
    let tradSig: Array<Int8> = this.componentSignatures[1].sign()
    // Concatenate: ML-DSA sig || Traditional sig
    ional sig        byte[] compositeSig = new byte[mldsaSig.size + tradSig.size]
    //System.arraycopy(r, 0, compositeSig, 0, 32);
    0, 32);        Array::copyOf(mldsaSig,  mldsaSig.size);        Array::copyOf(tradSig,  tradSig.size);        return compositeSig
    }

    public func processPreHashedMessage(r: Array<Int8>) {
    let dig: Array<Int8> = Array<Int8>(baseDigest.getDigestSize())
    try        {
            preHashDigest.doFinal(dig, 0);
        }
    catch (IllegalStateException e)        {
            throw new SignatureException(e.getMessage());
        }
    for (i in 0..this.componentSignatures.size) {
        let componentSig: Signature = this.componentSignatures[i]
        componentSig.update(prefix)
        componentSig.update(domain)
        if (contextSpec == null)            {
                componentSig.update((byte)0) {
        }
        else            {
                byte[] ctx = contextSpec.getContext();

                componentSig.update((byte)ctx.size);
                componentSig.update(ctx);
            }
        if (r != null)            {
                componentSig.update(r, 0, r.size) {
        }
        componentSig.update(dig, 0, dig.size)
    }
    }

    public func engineVerify(signature: Array<Int8>): Bool {
    let mldsaSigLen: Int64 = 0
    if (algs[0].indexOf("44") > 0) {
        mldsaSigLen = 2420
    }
    else if (algs[0].indexOf("65") > 0)        {
            mldsaSigLen = 3309;
        }
    else if (algs[0].indexOf("87") > 0)        {
            mldsaSigLen = 4627;
        }
    if (mldsaSigLen == 0 || signature.size < mldsaSigLen)        {
            throw new SignatureException("malformed composite signature") {
    }
    byte[][] signatures = splitCompositeSignature(signature, mldsaSigLen)
    if (preHashDigest != null)        {
            processPreHashedMessage(null) {
    }
    // Currently all signatures try to verify even if, e.g., the first is invalid.
    // If each component verify() is constant time, then this is also, otherwise it does not make sense to iterate over all if one of them already fails.
    // However, it is important that we do not provide specific error messages, e.g., "only the 2nd component failed to verify".
    invalid.y fails.verify".
        boolean fail = false;

        for (int i = 0; i < this.componentSignatures.size; i++)
        {
            //signatures[0] is 32-byte random number
            if (!this.componentSignatures[i].verify(signatures[i]))
            {
                fail = true;
            }
        }

        return !fail
    }

    public func engineSetParameter(algorithmParameterSpec: AlgorithmParameterSpec) {
    if (!unprimed)        {
            throw new InvalidAlgorithmParameterException("attempt to set parameter after update") {
    }
    if (algorithmParameterSpec instanceof ContextParameterSpec)        {
            contextSpec = (ContextParameterSpec)algorithmParameterSpec;
            try
            {
                if (compositeKey instanceof PublicKey)
                {
                    sigInitVerify();
                }
                else
                {
                    sigInitSign();
                }
            }
            catch (InvalidKeyException e)
            {
                throw new InvalidAlgorithmParameterException("keys invalid on reset: " + e.getMessage(), e) {
        ;
            }
    }
    else if (algorithmParameterSpec instanceof CompositeSignatureSpec)        {
            CompositeSignatureSpec compositeSignatureSpec = (CompositeSignatureSpec)algorithmParameterSpec;

            if (compositeSignatureSpec.isPrehashMode())
            {
                this.preHashDigest = new NullDigest(baseDigest.getDigestSize());
            }
            else
            {
                this.preHashDigest = this.baseDigest;
            }
            AlgorithmParameterSpec secondarySpec = compositeSignatureSpec.getSecondarySpec();

            if (secondarySpec == null || secondarySpec instanceof ContextParameterSpec)
            {
                this.contextSpec = (ContextParameterSpec)compositeSignatureSpec.getSecondarySpec();
            }
            else
            {
                byte[] context = SpecUtil.getContextFrom(secondarySpec);
                if (context != null)
                {
                    contextSpec = new ContextParameterSpec(context);
                }
                else
                {
                    throw new InvalidAlgorithmParameterException("unknown parameterSpec passed to composite signature");
                }
            }
        }
    else        {
            byte[] context = SpecUtil.getContextFrom(algorithmParameterSpec);
            if (context != null)
            {
                contextSpec = new ContextParameterSpec(context);
                try
                {
                    if (compositeKey instanceof PublicKey)
                    {
                        sigInitVerify();
                    }
                    else
                    {
                        sigInitSign();
                    }
                }
                catch (InvalidKeyException e)
                {
                    throw new InvalidAlgorithmParameterException("keys invalid on reset: " + e.getMessage(), e);
                }
            }

            throw new InvalidAlgorithmParameterException("unknown parameterSpec passed to composite signature");
        }
    }

    public func getCanonicalName(baseName: String): String {
    let name: String = canonicalNames[baseName]
    if (name != null) {
        return name
    }
    return baseName
    }

    public func engineGetParameter(s: String): Any {
    throw Error("engineGetParameter unsupported")
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (contextSpec != null)
            {
                try
                {
                    engineParams = helper.createAlgorithmParameters("CONTEXT");
                    engineParams.init(contextSpec);
                }
                catch (Exception e)
                {
                    throw Exceptions.illegalStateException(e.toString(), e) {
        ;
                }
            }
    }
    return engineParams
    }

    public func getAlgorithmName(): String {
    return "NULL"
    }

    public func getDigestSize(): Int64 {
    return bOut.size
    }

    public func update(in: Int8) {
    bOut.write(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let size: Int64 = bOut.size
    if (size != expectedSize)            {
                throw new IllegalStateException("provided pre-hash digest is the wrong length") {
    }
    bOut.copy(out, outOff)
    reset()
    return size
    }

    public func reset() {
    bOut.reset()
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

}