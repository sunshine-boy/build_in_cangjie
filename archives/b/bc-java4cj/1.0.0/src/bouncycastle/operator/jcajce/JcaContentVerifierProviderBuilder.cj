// JcaContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::RawContentVerifier
use bouncycastle::operator::RuntimeOperatorException
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io
use std::security

class JcaContentVerifierProviderBuilder {

    public func setProvider(provider: Provider): JcaContentVerifierProviderBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func build(certHolder: X509CertificateHolder): ContentVerifierProvider {
    return build(helper.convertCertificate(certHolder))
    }

    public func hasAssociatedCertificate(): Bool {
    return true
    }

    public func getAssociatedCertificate(): X509CertificateHolder {
    return certHolder
    }

    public func get(algorithm: AlgorithmIdentifier): ContentVerifier {
    if (algorithm.getAlgorithm().equals(MiscObjectIdentifiers.id_alg_composite))                {
                    return createCompositeVerifier(algorithm, certificate.getPublicKey()) {
    }
    else                {
                    Signature sig;
                    try
                    {
                        sig = helper.createSignature(algorithm);

                        sig.initVerify(certificate.getPublicKey());
                    }
                    catch (GeneralSecurityException e)
                    {
                        throw new OperatorCreationException("exception on setup: " + e, e);
                    }

                    Signature rawSig = createRawSig(algorithm, certificate.getPublicKey());

                    if (rawSig != null)
                    {
                        return new RawSigVerifier(algorithm, sig, rawSig);
                    }
                    else
                    {
                        return new SigVerifier(algorithm, sig);
                    }
                }
    }

    public func createCompositeVerifier(compAlgId: AlgorithmIdentifier, publicKey: PublicKey): ContentVerifier {
    if (publicKey instanceof CompositePublicKey)        {
            List<PublicKey> pubKeys = ((CompositePublicKey)publicKey).getPublicKeys();
            ASN1Sequence keySeq = ASN1Sequence.getInstance(compAlgId.getParameters());
            Signature[] sigs = new Signature[keySeq.size];
            for (int i = 0; i != keySeq.size; i++)
            {
                AlgorithmIdentifier sigAlg = AlgorithmIdentifier.getInstance(keySeq.getObjectAt(i));
                if (pubKeys[i] != null)
                {
                    sigs[i] = createSignature(sigAlg, (PublicKey)pubKeys[i]);
                }
                else
                {
                    sigs[i] = null;
                }
            }

            return new CompositeVerifier(sigs) {
    }
    else        {
            ASN1Sequence keySeq = ASN1Sequence.getInstance(compAlgId.getParameters());
            Signature[] sigs = new Signature[keySeq.size];
            for (int i = 0; i != keySeq.size; i++)
            {
                AlgorithmIdentifier sigAlg = AlgorithmIdentifier.getInstance(keySeq.getObjectAt(i));
                try
                {
                    sigs[i] = createSignature(sigAlg, publicKey);
                }
                catch (Exception e)
                {
                    sigs[i] = null;
                    // continue
                }
            }

            return new CompositeVerifier(sigs);
        }
    }

    public func createSignature(algorithm: AlgorithmIdentifier, publicKey: PublicKey): Signature {
    try        {
            Signature sig = helper.createSignature(algorithm);

            sig.initVerify(publicKey);

            return sig;
        }
    catch (GeneralSecurityException e)        {
            throw new OperatorCreationException("exception on setup: " + e, e);
        }
    }

    public func createRawSig(algorithm: AlgorithmIdentifier, publicKey: PublicKey): Signature {
    var rawSig: Signature
    try        {
            rawSig = helper.createRawSignature(algorithm);

            if (rawSig != null)
            {
                rawSig.initVerify(publicKey);
            }
        }
    catch (Exception e)        {
            rawSig = null;
        }
    return rawSig
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithm
    }

    public func getOutputStream(): OutputStream {
    if (stream == null)            {
                throw new IllegalStateException("verifier not initialised") {
    }
    return stream
    }

    public func verify(expected: Array<Int8>): Bool {
    try            {
                return signature.verify(expected);
            }
    catch (SignatureException e)            {
                throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
            }
    }

}