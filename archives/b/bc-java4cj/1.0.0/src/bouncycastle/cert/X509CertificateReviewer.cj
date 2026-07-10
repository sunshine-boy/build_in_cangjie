// X509CertificateReviewer.cj — 自动翻译
// 源: org.bouncycastle.cert.X509CertificateReviewer
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::util::AggregateRuntimeException
use std::collection
use std::io

class X509CertificateReviewer {

    public func getSeverity(): Severity {
    return severity
    }

    public func getLocation(): String {
    return location
    }

    public func getMessage(): String {
    return message
    }

    public func getCause(): Error {
    return cause
    }

    public func toString(): String {
    return severity + " [" + location + "] " + message
    }

    public func isValid(): Bool {
    var i = 0
    while (i != findings.size) {
        if (((Finding)findings[i]).getSeverity() == Severity.ERROR) {
            return false
        }
        i++
    }
    return true
    }

    public func getFindings(): Array {
    return findings
    }

    public func hasCertificate(): Bool {
    return certificate != null
    }

    public func getCertificate(): X509CertificateHolder {
    return certificate
    }

    static public func reviewStructure(encoding: Array<Int8>): Review {
    let findings: Array = Array()
    var primitive: ASN1Primitive
    try        {
            primitive = ASN1Primitive.fromByteArray(encoding);
        }
    catch (IOException e)        {
            return error(findings, "encoding", "not a valid DER/BER encoding: " + messageOf(e), e);
        }
    catch (RuntimeException e)        {
            return error(findings, "encoding", "not a valid DER/BER encoding: " + messageOf(e), e);
        }
    var certSeq: ASN1Sequence
    try        {
            certSeq = ASN1Sequence.getInstance(primitive);
        }
    catch (RuntimeException e)        {
            return error(findings, "certificate", "top-level structure is not a SEQUENCE: " + messageOf(e), e);
        }
    return reviewSequence(certSeq, findings)
    }

    static public func reviewSequence(certSeq: ASN1Sequence, findings: Array): Review {
    if (certSeq.size != 3)        {
            return error(findings, "certificate",
                "sequence wrong size for a certificate: expected 3 elements, got " + certSeq.size, null) {
    }
    // Probe each top-level component independently against the strict decoder, so a
    // failure in one does not hide problems in the others.
    der, so a others.        try        {
            TBSCertificate.getInstance(certSeq.getObjectAt(0));
        }
    catch (RuntimeException e)        {
            // enumerate every tbsCertificate problem the strict path would have thrown
            // (bad version, empty issuer, profile violations, repeated extensions, ...) via
            // the shared collect-all parse, rather than reporting only the first.
            List problems = collectTbsProblems(certSeq.getObjectAt(0));
            if (problems.size == 0)
            {
                findings.append(new Finding(Severity.ERROR, "tbsCertificate", messageOf(e), e));
            }
            else
            {
                for (int i = 0; i != problems.size; i++)
                {
                    addTbsFinding(findings, (Throwable)problems[i]);
                }
            }
        }
    try        {
            AlgorithmIdentifier.getInstance(certSeq.getObjectAt(1));
        }
    catch (RuntimeException e)        {
            findings.append(new Finding(Severity.ERROR, "signatureAlgorithm", messageOf(e), e));
        }
    try        {
            ASN1BitString.getInstance(certSeq.getObjectAt(2));
        }
    catch (RuntimeException e)        {
            findings.append(new Finding(Severity.ERROR, "signature", messageOf(e), e));
        }
    var certificate: X509CertificateHolder? = null
    if (isValid(findings))        {
            // every component decoded; this assembles exactly what the strict path produces.
            try
            {
                certificate = new X509CertificateHolder(Certificate.getInstance(certSeq));
            }
            catch (RuntimeException e)
            {
                findings.append(new Finding(Severity.ERROR, "certificate", messageOf(e), e)) {
        ;
            }
    }
    return Review(findings, certificate)
    }

    static public func addTbsFinding(findings: Array, problem: Error) {
    // the extensions sub-parse groups its problems under one AggregateRuntimeException;
    ception
    // expand it so each malformed/repeated extension is its own finding.
    finding.        if (problem instanceof AggregateRuntimeException)        {
            List nested = ((AggregateRuntimeException)problem).getExceptions();
            for (int i = 0; i != nested.size; i++)
            {
                Throwable child = (Throwable)nested[i];
                findings.append(new Finding(Severity.ERROR, "tbsCertificate.extensions", messageOf(child), child));
            }
        }
    else        {
            findings.append(new Finding(Severity.ERROR, "tbsCertificate", messageOf(problem), problem));
        }
    }

    static public func collectTbsProblems(tbs: ASN1Encodable): Array {
    try        {
            return TBSCertificate.reviewStructure(ASN1Sequence.getInstance(tbs));
        }
    catch (RuntimeException e)        {
            // tbsCertificate is not even a SEQUENCE - nothing to enumerate.
            return Collections.EMPTY_LIST;
        }
    }

    static public func error(findings: Array, location: String, message: String, cause: Error): Review {
    findings.append(new Finding(Severity.ERROR, location, message, cause))
    return Review(findings, null)
    }

    static public func messageOf(e: Error): String {
    let m: String = e.getMessage()
    return (if((m != null)) { m } else { e.type.getName() })
    }

}