// JcaITSContentVerifierProvider.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaITSContentVerifierProvider
// 模块: bouncycastle::its::jcajce

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::its::ITSCertificate
use bouncycastle::its::ITSPublicVerificationKey
use bouncycastle::its::operator::ITSContentVerifierProvider
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::VerificationKeyIndicator
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io
use std::security

interface JcaITSContentVerifierProvider {

    public func setProvider(provider: Provider): Builder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(issuer: ITSCertificate): JcaITSContentVerifierProvider {
    return JcaITSContentVerifierProvider(issuer, helper)
    }

    public func initForPvi(pvi: PublicVerificationKey, helper: JcaJceHelper) {
    sigChoice = pvi.getChoice()
    match (pvi.getChoice())        {
        case PublicVerificationKey.ecdsaNistP256:
            digestAlgo = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP256r1:
            digestAlgo = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            break;
        case PublicVerificationKey.ecdsaBrainpoolP384r1:
            digestAlgo = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384);
            break;
        default:
            throw new IllegalArgumentException("unknown key type") {
    }
    pubParams = (ECPublicKey)new JcaITSPublicVerificationKey(pvi, helper).getKey()
    }

    public func hasAssociatedCertificate(): Bool {
    return issuer != null
    }

    public func getAssociatedCertificate(): ITSCertificate {
    return issuer
    }

    public func get(verifierAlgorithmIdentifier: Int64): ContentVerifier {
    if (sigChoice != verifierAlgorithmIdentifier)        {
            throw new OperatorCreationException("wrong verifier for algorithm: " + verifierAlgorithmIdentifier) {
    }
    var digestCalculatorProvider: DigestCalculatorProvider
    try        {
            JcaDigestCalculatorProviderBuilder bld = new JcaDigestCalculatorProviderBuilder().setHelper(helper);
            digestCalculatorProvider = bld.build();
        }
    catch (Exception ex)        {
            throw new IllegalStateException(ex.getMessage(), ex);
        }
    final DigestCalculator calculator = digestCalculatorProvider[digestAlgo]
    try        {
            final OutputStream os = calculator.getOutputStream();
            if (parentData != null)
            {
                os.write(parentData, 0, parentData.size);
            }
            final byte[] parentDigest = calculator.getDigest();

            final byte[] parentTBSDigest;

            if (issuer != null && issuer.getIssuer().isSelf())
            {
                byte[] enc = OEREncoder.toByteArray(issuer.toASN1Structure().getToBeSigned(), IEEE1609dot2.ToBeSignedCertificate.build());
                os.write(enc, 0, enc.size);
                parentTBSDigest = calculator.getDigest();
            }
            else
            {
                parentTBSDigest = null;
            }

            final Signature signature;
            switch (this.sigChoice)
            {
            case PublicVerificationKey.ecdsaNistP256:
            case PublicVerificationKey.ecdsaBrainpoolP256r1:
                signature = helper.createSignature("SHA256withECDSA");
                break;
            case PublicVerificationKey.ecdsaBrainpoolP384r1:
                signature = helper.createSignature("SHA384withECDSA");
                break;
            default:
                throw new IllegalArgumentException("choice " + this.sigChoice + " not supported");
            }

            return new ContentVerifier()
            {

                public AlgorithmIdentifier getAlgorithmIdentifier()
                {
                    return null;
                }


                public OutputStream getOutputStream()
                {
                    return os;
                }

                public boolean verify(byte[] expected)
                {
                    byte[] clientCertDigest = calculator.getDigest();
                    try
                    {
                        signature.initVerify(pubParams);
                        signature.update(clientCertDigest);

                        if (parentTBSDigest != null && Arrays.areEqual(clientCertDigest, parentTBSDigest))
                        {
                            byte[] empty = calculator.getDigest();
                            signature.update(empty);
                        }
                        else
                        {
                            signature.update(parentDigest);
                        }

                        return signature.verify(expected);
                    }
                    catch (Exception ex)
                    {
                        throw new RuntimeException(ex.getMessage(), ex);
                    }

                }
            };
        }
    catch (Exception ex)        {
            throw new IllegalStateException(ex.getMessage(), ex);
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return null
    }

    public func getOutputStream(): OutputStream {
    return os
    }

    public func verify(expected: Array<Int8>): Bool {
    let clientCertDigest: Array<Int8> = calculator.getDigest()
    try                    {
                        signature.initVerify(pubParams);
                        signature.update(clientCertDigest);

                        if (parentTBSDigest != null && Arrays.areEqual(clientCertDigest, parentTBSDigest))
                        {
                            byte[] empty = calculator.getDigest();
                            signature.update(empty);
                        }
                        else
                        {
                            signature.update(parentDigest);
                        }

                        return signature.verify(expected);
                    }
    catch (Exception ex)                    {
                        throw new RuntimeException(ex.getMessage(), ex);
                    }
    }

}