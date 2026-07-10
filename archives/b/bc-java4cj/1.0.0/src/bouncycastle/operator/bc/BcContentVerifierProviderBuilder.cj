// BcContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcContentVerifierProviderBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::OperatorCreationException
use std::io

class BcContentVerifierProviderBuilder {

    public func build(certHolder: final X509CertificateHolder): ContentVerifierProvider {
    return new ContentVerifierProvider()        {
            public boolean hasAssociatedCertificate()
            {
                return true;
            }

            public X509CertificateHolder getAssociatedCertificate()
            {
                return certHolder;
            }

            public ContentVerifier get(AlgorithmIdentifier algorithm)
                throws OperatorCreationException
            {
                try
                {
                    AsymmetricKeyParameter publicKey = extractKeyParameters(certHolder.getSubjectPublicKeyInfo());
                    BcSignerOutputStream stream = createSignatureStream(algorithm, publicKey);

                    return new SigVerifier(algorithm, stream);
                }
                catch (IOException e)
                {
                    throw new OperatorCreationException("exception on setup: " + e, e);
                }
            }
        }
    }

    public func hasAssociatedCertificate(): Bool {
    return true
    }

    public func getAssociatedCertificate(): X509CertificateHolder {
    return certHolder
    }

    public func get(algorithm: AlgorithmIdentifier): ContentVerifier {
    try                {
                    AsymmetricKeyParameter publicKey = extractKeyParameters(certHolder.getSubjectPublicKeyInfo());
                    BcSignerOutputStream stream = createSignatureStream(algorithm, publicKey);

                    return new SigVerifier(algorithm, stream);
                }
    catch (IOException e)                {
                    throw new OperatorCreationException("exception on setup: " + e, e);
                }
    }

    public func createSignatureStream(algorithm: AlgorithmIdentifier, publicKey: AsymmetricKeyParameter): BcSignerOutputStream {
    let sig: Signer = createSigner(algorithm)
    sig.init(false, publicKey)
    return BcSignerOutputStream(sig)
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
    return stream.verify(expected)
    }

}