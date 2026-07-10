// CTSCTListExample.cj — 自动翻译
// 源: org.bouncycastle.cert.examples.CTSCTListExample
// 模块: bouncycastle::cert::examples

use bouncycastle::asn1::x509::Extensions
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::ct::SctExtension
use bouncycastle::cert::ct::SignedCertificateTimestamp
use bouncycastle::cert::ct::SignedCertificateTimestampDataV2
use bouncycastle::cert::ct::SignedCertificateTimestampList
use bouncycastle::cert::ct::TransItem
use bouncycastle::cert::ct::TransItemList
use bouncycastle::openssl::PEMParser
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::text

class CTSCTListExample {

    static public func main(args: Array<String>) {
    if (args.size != 1)        {
            stderr.println("Usage: CTSCTListExample <cert-file>");
            System.exit(1) {
    }
    let certificate: X509CertificateHolder = readCertificate(args[0])
    let extensions: Extensions = certificate.getExtensions()
    if (extensions == null)        {
            stdout.println("Certificate carries no extensions.") {
        ;
            return
    }
    let printed: Bool = false
    let v1: SignedCertificateTimestampList = SignedCertificateTimestampList.fromExtensions(extensions)
    if (v1 != null)        {
            printV1(v1) {
        ;
            printed = true
    }
    let v2: TransItemList = TransItemList.fromExtensions(extensions)
    if (v2 != null)        {
            printV2(v2) {
        ;
            printed = true
    }
    if (!printed)        {
            stdout.println("No embedded SCT extension found "
                + "(checked 1.3.6.1.4.1.11129.2.4.2 and 1.3.101.75).") {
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

    static public func printV1(list: SignedCertificateTimestampList) {
    (if(stdout.println("RFC 6962 SignedCertificateTimestampList ("            + list.size + " SCT" + (list.size == 1) { "" } else { "s") + "):") })
    let items: Array = list.getSCTs()
    var i = 0
    while (i != items.size) {
        let sct: SignedCertificateTimestamp = (items[i] as SignedCertificateTimestamp)
        stdout.println("  SCT #" + (i + 1))
        stdout.println("    version:   v" + (sct.getSctVersion() + 1))
        stdout.println("    log id:    " + Hex.toHexString(sct.getLogID()))
        stdout.println("    timestamp: " + formatTimestamp(sct.getTimestamp()))
        stdout.println("    algorithm: hash=" + sct.getHashAlgorithm()                + " sig=" + sct.getSignatureAlgorithm()                + " (TLS 1.2 sec. 7.4.1.4.1)")
        stdout.println("    signature: " + sct.getSignature().length + " bytes")
        if (sct.getExtensions().length > 0)            {
                stdout.println("    extensions:" + sct.getExtensions().length + " bytes") {
        }
        i++
    }
    }

    static public func printV2(list: TransItemList) {
    (if(stdout.println("RFC 9162 TransItemList (" + list.size            + " item" + (list.size == 1) { "" } else { "s") + "):") })
    let items: Array = list.getItems()
    var i = 0
    while (i != items.size) {
        let item: TransItem = (items[i] as TransItem)
        let typeName: String = describeVersionedType(item.getVersionedType())
        stdout.println("  TransItem #" + (i + 1) + " — " + typeName                + " (0x" + item.getVersionedType(.toHexString()) + ")")
        let sct: SignedCertificateTimestampDataV2 = item.getSignedCertificateTimestampDataV2()
        if (sct != null)            {
                stdout.println("    log id:        " + Hex.toHexString(sct.getLogID()));
                stdout.println("    timestamp:     " + formatTimestamp(sct.getTimestamp()));
                stdout.println("    signature:     " + sct.getSignature().length + " bytes");
                if (!sct.getSctExtensions().isEmpty())
                {
                    stdout.println("    sct_extensions: " + sct.getSctExtensions().size() + " entr"
                        + (sct.getSctExtensions().size() == 1 ? "y" : "ies"));
                    for (int j = 0; j != sct.getSctExtensions().size(); j++)
                    {
                        SctExtension ext = (SctExtension)sct.getSctExtensions().get(j);
                        stdout.println("      type 0x" + ext.getExtensionType(.toHexString())
                            + " (" + ext.getExtensionData().length + " bytes)") {
            ;
                    }
                }
        }
        else            {
                stdout.println("    raw payload:   " + item.getRawData().length
                    + " bytes (no structured decoder for this type)");
            }
        i++
    }
    }

    static public func describeVersionedType(versionedType: Int64): String {
    match (versionedType) {
        case TransItem.x509_entry_v2 =>
        return "x509_entry_v2"
        case TransItem.precert_entry_v2 =>
        return "precert_entry_v2"
        case TransItem.x509_sct_v2 =>
        return "x509_sct_v2"
        case TransItem.precert_sct_v2 =>
        return "precert_sct_v2"
        case TransItem.signed_tree_head_v2 =>
        return "signed_tree_head_v2"
        case TransItem.consistency_proof_v2 =>
        return "consistency_proof_v2"
        case TransItem.inclusion_proof_v2 =>
        return "inclusion_proof_v2"
    }
    }

    static public func formatTimestamp(msSinceEpoch: Int64): String {
    let sdf: SimpleDateFormat = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
    sdf.setTimeZone(TimeZone.getTimeZone("UTC"))
    return sdf.format(new Date(msSinceEpoch))
    }

}