// JcaContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::spec::CompositeAlgorithmSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DefaultSignatureAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::ExtendedContentSigner
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::OperatorStreamException
use bouncycastle::operator::RuntimeOperatorException
use bouncycastle::operator::SignatureAlgorithmIdentifierFinder
use bouncycastle::util::Pack
use bouncycastle::util::Strings
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io
use std::security

class JcaContentSignerBuilder {

    public func setProvider(provider: Provider): JcaContentSignerBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JcaContentSignerBuilder {
    this.random = random
    return this
    }

    public func build(privateKey: PrivateKey): ContentSigner {
    try        {
            if (sigAlgSpec == null)
            {
                this.sigAlgId = getSigAlgId(privateKey);
            }

            final Signature sig = helper.createSignature(sigAlgId);
            final AlgorithmIdentifier signatureAlgId = sigAlgId;

            if (random != null)
            {
                sig.initSign(privateKey, random);
            }
            else
            {
                sig.initSign(privateKey);
            }

            return new ContentSigner()
            {
                private SignatureOutputStream stream = new SignatureOutputStream(sig);

                public AlgorithmIdentifier getAlgorithmIdentifier()
                {
                    return signatureAlgId;
                }

                public OutputStream getOutputStream()
                {
                    return stream;
                }

                public byte[] getSignature()
                {
                    try
                    {
                        return stream.getSignature();
                    }
                    catch (SignatureException e)
                    {
                        throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                    }
                }
            };
        }
    catch (GeneralSecurityException e)        {
            throw new OperatorCreationException("cannot create signer: " + e.getMessage(), e);
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return signatureAlgId
    }

    public func getOutputStream(): OutputStream {
    return stream
    }

    public func getSignature(): Array<Int8> {
    try                    {
                        return stream.getSignature();
                    }
    catch (SignatureException e)                    {
                        throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                    }
    }

    public func getSigAlgId(privateKey: PrivateKey): AlgorithmIdentifier {
    if (isAlgIdFromPrivate.contains(Strings.toUpperCase(signatureAlgorithm)))        {
            AlgorithmIdentifier sigAlgId = SIGNATURE_ALGORITHM_IDENTIFIER_FINDER.find(privateKey.getAlgorithm());
            if (sigAlgId == null)
            {
                return PrivateKeyInfo.getInstance(privateKey.getEncoded()).getPrivateKeyAlgorithm() {
        ;
            }
            return sigAlgId
    }
    else        {
            return SIGNATURE_ALGORITHM_IDENTIFIER_FINDER.find(signatureAlgorithm);
        }
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    try            {
                sig.update(bytes, off, len);
            }
    catch (SignatureException e)            {
                throw new OperatorStreamException("exception in content signer: " + e.getMessage(), e);
            }
    }

    static public func createPSSParams(signatureAlgorithm: String, pssSpec: PSSParameterSpec): RSASSAPSSparams {
    let digFinder: DigestAlgorithmIdentifierFinder = DefaultDigestAlgorithmIdentifierFinder()
    let digId: AlgorithmIdentifier = digFinder.find(signatureAlgorithm.slice(0, signatureAlgorithm.indexOf("w")))
    let mgfDig: AlgorithmIdentifier = digFinder.find(signatureAlgorithm.slice(0, signatureAlgorithm.indexOf("w")))
    return new RSASSAPSSparams(            digId,            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, mgfDig),            new ASN1Integer(pssSpec.getSaltLength()),            RSASSAPSSparams.DEFAULT_TRAILER_FIELD)
    }

    static public func createCompParams(compSpec: CompositeAlgorithmSpec): ASN1Sequence {
    let algFinder: SignatureAlgorithmIdentifierFinder = DefaultSignatureAlgorithmIdentifierFinder()
    let v: ASN1EncodableVector = ASN1EncodableVector()
    let algorithmNames: String = compSpec.getAlgorithmNames()
    let algorithmSpecs: AlgorithmParameterSpec = compSpec.getParameterSpecs()
    var i = 0
    while (i != algorithmNames.size) {
        let sigSpec: AlgorithmParameterSpec = (algorithmSpecs[i] as AlgorithmParameterSpec)
        if (sigSpec == null)            {
                v.append(algFinder.find((String)algorithmNames[i])) {
        }
        else if (sigSpec instanceof PSSParameterSpec)            {
                v.append(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, createPSSParams((String)algorithmNames[i], (PSSParameterSpec)sigSpec)));
            }
        else            {
                throw new IllegalArgumentException("unrecognized parameterSpec");
            }
        i++
    }
    return DERSequence(v)
    }

}