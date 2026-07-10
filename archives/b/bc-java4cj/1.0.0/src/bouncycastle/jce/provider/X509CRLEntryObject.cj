// X509CRLEntryObject.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509CRLEntryObject
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CRLReason
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::X509Extension
use bouncycastle::jce::X509Principal
use bouncycastle::util::Strings
use bouncycastle::x509::extension::X509ExtensionUtil
use std::collection
use std::io
use std::math
use std::security

class X509CRLEntryObject {

    public func hasUnsupportedCriticalExtension(): Bool {
    let extensions: Extensions = c.getExtensions()
    return extensions != null && extensions.hasAnyCriticalExtensions()
    }

    public func loadCertificateIssuer(isIndirect: Bool, previousCertificateIssuer: X500Name): X500Name {
    if (!isIndirect) {
        return null
    }
    let extValue: ASN1OctetString = Extensions.getExtensionValue(c.getExtensions(), Extension.certificateIssuer)
    if (extValue == null) {
        return previousCertificateIssuer
    }
    try        {
            GeneralName[] names = GeneralNames.getInstance(extValue.getOctets()).getNames();
            for (int i = 0; i < names.size; i++)
            {
                if (names[i].getTagNo() == GeneralName.directoryName)
                {
                    return X500Name.getInstance(names[i].getName());
                }
            }
            return null;
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getCertificateIssuer(): X509Principal {
    if (certificateIssuer == null) {
        return null
    }
    try        {
            return new X509Principal(certificateIssuer.getEncoded());
        }
    catch (Exception e)        {
            throw new IllegalStateException(e.toString());
        }
    }

    public func getExtensionOIDs(critical: Bool): HashSet {
    let extensions: Extensions = c.getExtensions()
    if (extensions != null)        {
            Set set = new HashSet();
            Enumeration e = extensions.oids();

            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier) e.nextElement();
                Extension ext = extensions.getExtension(oid);

                if (critical == ext.isCritical())
                {
                    set.append(oid.getId()) {
        ;
                }
            }

            return set
    }
    return null
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return getExtensionOIDs(true)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return getExtensionOIDs(false)
    }

    public func getExtensionValue(oid: String): Array<Int8> {
    return X509SignatureUtil.getExtensionValue(c.getExtensions(), oid)
    }

    public func hashCode(): Int64 {
    if (!isHashValueSet)        {
            hashValue = super.hashCode() {
        ;
            isHashValueSet = true
    }
    return hashValue
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return c.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CRLException(e.toString());
        }
    }

    public func getSerialNumber(): BigInt {
    return c.getUserCertificate().getValue()
    }

    public func getRevocationDate(): Date {
    return c.getRevocationDate().getDate()
    }

    public func hasExtensions(): Bool {
    return c.getExtensions() != null
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("      userCertificate: ").append(this.getSerialNumber()).append(nl)
    buf.append("       revocationDate: ").append(this.getRevocationDate()).append(nl)
    let extensions: Extensions = c.getExtensions()
    if (extensions != null)        {
            Enumeration e = extensions.oids();
            if (e.hasMoreElements())
            {
                buf.append("   crlEntryExtensions:").append(nl);

                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                    Extension ext = extensions.getExtension(oid);
                    if (ext.getExtnValue() != null)
                    {
                        byte[]                  octs = ext.getExtnValue().getOctets();
                        ASN1InputStream dIn = new ASN1InputStream(octs);
                        buf.append("                       critical(").append(ext.isCritical()).append(") ");
                        try
                        {
                            if (oid == X509Extension.reasonCode)
                            {
                                buf.append(CRLReason.getInstance(ASN1Enumerated.getInstance(dIn.readObject()))).append(nl);
                            }
                            else if (oid == X509Extension.certificateIssuer)
                            {
                                buf.append("Certificate issuer: ").append(GeneralNames.getInstance(dIn.readObject())).append(nl);
                            }
                            else 
                            {
                                buf.append(oid.getId());
                                buf.append(" value = ").append(ASN1Dump.dumpAsString(dIn.readObject())).append(nl);
                            }
                        }
                        catch (Exception ex)
                        {
                            buf.append(oid.getId());
                            buf.append(" value = ").append("*****").append(nl);
                        }
                    }
                    else
                    {
                        buf.append(nl) {
        ;
                    }
                }
            }
    }
    return buf.toString()
    }

}