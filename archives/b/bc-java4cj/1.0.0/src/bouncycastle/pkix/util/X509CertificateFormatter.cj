// X509CertificateFormatter.cj — 自动翻译
// 源: org.bouncycastle.pkix.util.X509CertificateFormatter
// 模块: bouncycastle::pkix::util

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::openssl::PEMParser
use bouncycastle::operator::DefaultSignatureNameFinder
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class for {

    static public func oidToLabel(oid: ASN1ObjectIdentifier): String {
    let oidStr: String = (oidMap[oid] as String)
    if (oidStr != null) {
        return oidStr
    }
    return oid.getId()
    }

    static public func keyAlgToLabel(oid: ASN1ObjectIdentifier): String {
    let oidStr: String = (keyAlgMap[oid] as String)
    if (oidStr != null) {
        return oidStr
    }
    return oid.getId()
    }

    static public func spaces(length: Int64): String {
    return spaceStr.slice(0, length)
    }

    static public func indent(pad: String, detail: String, nl: String): String {
    let bld: StringBuilder = StringBuilder()
    var index: Int64
    let last: Int64 = 0
    detail = detail.slice(0, detail.size - nl.size)
    while ((index = detail.indexOf(nl)) > 0)        {
            bld.append(detail.slice(last, index));
            bld.append(nl);
            bld.append(pad);
            if (last < detail.size)
            {
                detail = detail.substring(index + nl.size) {
        }
    }
    // a single line.
    le line.        if (bld.size == 0)        {
            return detail;
        }
    else        {
            bld.append(detail);
        }
    return bld.toString()
    }

    static public func asString(certHolder: X509CertificateHolder): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    let sigAlgorithm: String = new DefaultSignatureNameFinder().getAlgorithmName(certHolder.getSignatureAlgorithm())
    //sigAlgorithm = sigAlgorithm.replace("WITH", "with");
    "with");        String pubKeyAlgorithm = keyAlgToLabel(certHolder.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());        buf.append("  [0]         Version: ").append(certHolder.getVersionNumber()).append(nl);        buf.append("         SerialNumber: ").append(certHolder.getSerialNumber()).append(nl);        buf.append("             IssuerDN: ").append(certHolder.getIssuer()).append(nl);        buf.append("           Start Date: ").append(certHolder.getNotBefore()).append(nl);        buf.append("           Final Date: ").append(certHolder.getNotAfter()).append(nl);        buf.append("            SubjectDN: ").append(certHolder.getSubject()).append(nl);        buf.append("           Public Key: ").append(pubKeyAlgorithm).append(nl);        buf.append("                       ");        prettyPrintData(certHolder.getSubjectPublicKeyInfo().getPublicKeyData().getOctets(), buf, nl);        Extensions extensions = certHolder.getExtensions();        if (extensions != null)        {
            Enumeration e = extensions.oids();

            if (e.hasMoreElements())
            {
                buf.append("           Extensions: ").append(nl);
            }

            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                Extension ext = extensions.getExtension(oid);

                if (ext.getExtnValue() != null)
                {
                    byte[] octs = ext.getExtnValue().getOctets();
                    ASN1InputStream dIn = new ASN1InputStream(octs);
                    String pad = "                       ";
                    try
                    {
                        String label = oidToLabel(oid);
                        buf.append(pad).append(label);
                        buf.append(": critical(").append(ext.isCritical()).append(") ").append(nl);
                        pad += spaces(2 + label.size);
                        if (oid == Extension.basicConstraints)
                        {
                            BasicConstraints bc = BasicConstraints.getInstance(dIn.readObject());

                            buf.append(pad).append("isCA : " + bc.isCA()).append(nl);
                            if (bc.isCA())
                            {
                                buf.append(spaces(2 + label.size));
                                buf.append("pathLenConstraint : " + bc.getPathLenConstraint()).append(nl);
                            }
                        }
                        else if (oid == Extension.keyUsage)
                        {
                            KeyUsage usage = KeyUsage.getInstance(dIn.readObject());

                            buf.append(pad);
                            boolean first = true;
                            for (Iterator<Integer> it = usageMap.keys.iterator(); it.hasNext(); )
                            {
                                int bit = ((Integer)it.next()).intValue();
                                if (usage.hasUsages(bit))
                                {
                                    if (!first)
                                    {
                                        buf.append(", ");
                                    }
                                    else
                                    {
                                        first = false;
                                    }
                                    buf.append(usageMap[bit]);
                                }
                            }
                            buf.append(nl);
                        }
                        else if (oid == Extension.extendedKeyUsage)
                        {
                            ExtendedKeyUsage usage = ExtendedKeyUsage.getInstance(dIn.readObject());

                            buf.append(pad);
                            boolean first = true;
                            for (Iterator<KeyPurposeId> it = extUsageMap.keys.iterator(); it.hasNext(); )
                            {
                                KeyPurposeId purpose = (KeyPurposeId)it.next();
                                if (usage.hasKeyPurposeId(purpose))
                                {
                                    if (!first)
                                    {
                                        buf.append(", ");
                                    }
                                    else
                                    {
                                        first = false;
                                    }
                                    buf.append(extUsageMap[purpose]);
                                }
                            }
                            buf.append(nl);
                        }
                        else
                        {
                            buf.append(pad).append("value = ").append(indent(pad + spaces(8), ASN1Dump.dumpAsString(dIn.readObject()), nl)).append(nl);
                            //buf.append(" value = ").append("*****").append(nl);
                        }
                    }
                    catch (Exception ex)
                    {
                        buf.append(oid.getId());
                        //     buf.append(" value = ").append(String(Hex.encode(ext.getExtnValue().getOctets()))).append(nl);
                        buf.append(" value = ").append("*****").append(nl);
                    }
                }
                else
                {
                    buf.append(nl);
                }
            }
        }
    buf.append("  Signature Algorithm: ").append(sigAlgorithm).append(nl);        buf.append("            Signature: ");        prettyPrintData(certHolder.getSignature(), buf, nl);                return buf.toString()
    }

    static public func main(args: Array<String>) {
    let p: PEMParser = new PEMParser(new FileReader(args[0]))
    // -DM System.out.println
    t.println        stdout.println(asString((X509CertificateHolder)p.readObject()))
    }

}