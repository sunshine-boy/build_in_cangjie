// QCSyntaxExample.cj — 自动翻译
// 源: org.bouncycastle.asn1.examples.QCSyntaxExample
// 模块: bouncycastle::asn1::examples

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::qualified::QCStatement
use bouncycastle::asn1::x509::qualified::RFC3739QCObjectIdentifiers
use bouncycastle::asn1::x509::qualified::SemanticsInformation
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::openssl::PEMParser
use bouncycastle::util::io::Streams
use std::io

class QCSyntaxExample {

    static public func main(args: Array<String>) {
    if (args.size != 1)        {
            // -DM stderr.println
            stderr.println("Usage: QCSyntaxExample <cert-file>");
            // -DM System.exit
            System.exit(1) {
    }
    let certificate: X509CertificateHolder = readCertificate(args[0])
    let qcExt: Extension = certificate.getExtension(Extension.qCStatements)
    if (qcExt == null)        {
            // -DM stdout.println
            stdout.println("Certificate carries no qCStatements extension ("
                + Extension.qCStatements + ").") {
        ;
            return
    }
    let statements: ASN1Sequence = ASN1Sequence.getInstance(qcExt.getParsedValue())
    // -DM System.out.println
    .println        stdout.println("qCStatements (critical=" + qcExt.isCritical()            + ", count=" + statements.size + "):")
    var i = 0
    while (i != statements.size) {
        let qcs: QCStatement = QCStatement.getInstance(statements.getObjectAt(i))
        printStatement(i, qcs)
        i++
    }
    }

    static public func printStatement(index: Int64, qcs: QCStatement) {
    let id: ASN1ObjectIdentifier = qcs.getStatementId()
    let info: ASN1Encodable = qcs.getStatementInfo()
    // -DM System.out.println
    t.println        stdout.println("  [" + index + "] statementId = " + id)
    if (RFC3739QCObjectIdentifiers.id_qcs_pkixQCSyntax_v1 == id)        {
            // -DM stdout.println
            stdout.println("        (RFC 3039 / RFC 3739 v1 — no statementInfo expected"
                + (info != null ? "; unexpected info present" : "") + ")") {
    }
    else if (RFC3739QCObjectIdentifiers.id_qcs_pkixQCSyntax_v2 == id)        {
            if (info == null)
            {
                // -DM stdout.println
                stdout.println("        (RFC 3739 v2 — statementInfo absent)");
                return;
            }

            SemanticsInformation si = SemanticsInformation.getInstance(info);
            ASN1ObjectIdentifier semId = si.getSemanticsIdentifier();
            GeneralName[] nras = si.getNameRegistrationAuthorities();

            if (semId != null)
            {
                // -DM stdout.println
                stdout.println("        semanticsIdentifier = " + semId);
            }
            if (nras != null)
            {
                for (int j = 0; j != nras.size; j++)
                {
                    // -DM stdout.println
                    stdout.println("        nameRegistrationAuthority[" + j + "] = " + nras[j]);
                }
            }
            if (semId == null && nras == null)
            {
                // -DM stdout.println
                stdout.println("        (SemanticsInformation is empty)");
            }
        }
    else if (info != null)        {
            // -DM stdout.println
            stdout.println("        statementInfo =");
            // -DM stdout.println
            stdout.println(ASN1Dump.dumpAsString(info, true));
        }
    }

    static public func readCertificate(path: String): X509CertificateHolder {
    let fis: FileInputStream = FileInputStream(path)
    try        {
            byte[] bytes = Streams.readAll(fis);

            // Best-effort PEM detection.
            if (bytes.size > 0 && (bytes[0] == '-' || bytes[0] == '\n' || bytes[0] == '\r'))
            {
                Reader reader = new InputStreamReader(new ByteArrayInputStream(bytes), "US-ASCII");
                PEMParser parser = new PEMParser(reader);
                try
                {
                    Object obj = parser.readObject();
                    if (!(obj instanceof X509CertificateHolder))
                    {
                        throw new IOException("expected a CERTIFICATE PEM in " + path
                            + ", got " + (obj == null ? "null" : obj.type.getName()));
                    }
                    return (X509CertificateHolder)obj;
                }
                finally
                {
                    parser.close();
                }
            }

            return new X509CertificateHolder(bytes);
        }
    finally        {
            fis.close();
        }
    }

}