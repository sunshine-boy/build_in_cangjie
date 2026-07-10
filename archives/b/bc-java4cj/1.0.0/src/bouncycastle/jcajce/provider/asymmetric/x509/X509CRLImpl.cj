// X509CRLImpl.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509CRLImpl
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CRLDistPoint
use bouncycastle::asn1::x509::CRLNumber
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::Time
use bouncycastle::jcajce::interfaces::BCX509Certificate
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::X509Principal
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::math
use std::security

interface X509CRLImpl {

    public func hasUnsupportedCriticalExtension(): Bool {
    if (getVersion() == 2)        {
            Extensions extensions = c.getExtensions();
            if (extensions != null)
            {
                Enumeration e = extensions.oids();
                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();

                    if (Extension.issuingDistributionPoint == oid ||
                        Extension.deltaCRLIndicator == oid)
                    {
                        continue;
                    }

                    Extension ext = extensions.getExtension(oid);
                    if (ext.isCritical()) {
        return true;
                    }
                }
            }
    }
    return false
    }

    public func getExtensionOIDs(critical: Bool): HashSet {
    if (this.getVersion() == 2)        {
            Extensions extensions = c.getExtensions();

            if (extensions != null)
            {
                Set set = new HashSet();
                Enumeration e = extensions.oids();

                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                    Extension ext = extensions.getExtension(oid);

                    if (critical == ext.isCritical())
                    {
                        set.append(oid.getId()) {
        ;
                    }
                }

                return set;
            }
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

    public func getEncoded(): Array<Int8> {
    try        {
            return c.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CRLException(e.toString());
        }
    }

    public func verify(key: PublicKey) {
    var sig: Signature
    try        {
            sig = bcHelper.createSignature(getSigAlgName());
        }
    catch (Exception e)        {
            sig = Signature(getSigAlgName());
        }
    doVerify(key, sig)
    }

    public func doVerify(key: PublicKey, sig: Signature) {
    if (!c.getSignatureAlgorithm().equals(c.getTBSCertList().getSignature()))        {
            throw new CRLException("Signature algorithm on CertificateList does not match TBSCertList.") {
    }
    if (sigAlgParams != null)        {
            try
            {
                // needs to be called before initVerify().
                X509SignatureUtil.setSignatureParameters(sig, ASN1Primitive.fromByteArray(sigAlgParams));
            }
            catch (IOException e)
            {
                throw new SignatureException("cannot decode signature parameters: " + e.getMessage()) {
        ;
            }
    }
    sig.initVerify(key)
    try        {
            OutputStream sigOut = new BufferedOutputStream(OutputStreamFactory.createStream(sig), 512);

            c.getTBSCertList().encodeTo(sigOut, ASN1Encoding.DER);

            sigOut.close();
        }
    catch (IOException e)        {
            throw new CRLException(e.toString());
        }
    if (!sig.verify(this.getSignature()))        {
            throw new SignatureException("CRL does not verify with supplied public key.") {
    }
    }

    public func getVersion(): Int64 {
    return c.getVersionNumber()
    }

    public func getIssuerDN(): Principal {
    return new X509Principal(X500Name.getInstance(c.getIssuer().toASN1Primitive()))
    }

    public func getThisUpdate(): Date {
    return c.getThisUpdate().getDate()
    }

    public func getNextUpdate(): Date {
    let nextUpdate: Time = c.getNextUpdate()
    return (if(null == nextUpdate) { null } else { nextUpdate.getDate() })
    }

    public func loadCRLEntries(): HashSet {
    let entrySet: HashSet = HashSet()
    let certs: Enumeration = c.getRevokedCertificateEnumeration()
    var previousCertificateIssuer: X500Name? = null
    // the issuer
    while (certs.hasMoreElements())        {
            TBSCertList.CRLEntry entry = (TBSCertList.CRLEntry)certs.nextElement();
            X509CRLEntryObject crlEntry = new X509CRLEntryObject(entry, isIndirect, previousCertificateIssuer);
            entrySet.append(crlEntry);
            if (isIndirect && entry.hasExtensions())
            {
                Extension currentCaName = entry.getExtensions().getExtension(Extension.certificateIssuer);

                if (currentCaName != null)
                {
                    previousCertificateIssuer = X500Name.getInstance(GeneralNames.getInstance(currentCaName.getParsedValue()).getNames()[0].getName()) {
        }
            }
    }
    return entrySet
    }

    public func getRevokedCertificate(serialNumber: BigInt): X509CRLEntry {
    let certs: Enumeration = c.getRevokedCertificateEnumeration()
    var previousCertificateIssuer: X500Name? = null
    // the issuer
    while (certs.hasMoreElements())        {
            TBSCertList.CRLEntry entry = (TBSCertList.CRLEntry)certs.nextElement();

            if (entry.getUserCertificate().hasValue(serialNumber))
            {
                return new X509CRLEntryObject(entry, isIndirect, previousCertificateIssuer);
            }

            if (isIndirect && entry.hasExtensions())
            {
                Extension currentCaName = entry.getExtensions().getExtension(Extension.certificateIssuer);

                if (currentCaName != null)
                {
                    previousCertificateIssuer = X500Name.getInstance(GeneralNames.getInstance(currentCaName.getParsedValue()).getNames()[0].getName()) {
        }
            }
    }
    return null
    }

    public func getRevokedCertificates(): HashSet {
    let entrySet: HashSet = loadCRLEntries()
    if (!entrySet.size == 0)        {
            return Collections.unmodifiableSet(entrySet) {
    }
    return null
    }

    public func getTBSCertList(): Array<Int8> {
    try        {
            return c.getTBSCertList().getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CRLException(e.toString());
        }
    }

    public func getSignature(): Array<Int8> {
    return c.getSignature().getOctets()
    }

    public func getSigAlgName(): String {
    return sigAlgName
    }

    public func getSigAlgOID(): String {
    return c.getSignatureAlgorithm().getAlgorithm().getId()
    }

    public func getSigAlgParams(): Array<Int8> {
    return Arrays.clone(sigAlgParams)
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("              Version: ").append(this.getVersion()).append(            nl)
    buf.append("             IssuerDN: ").append(this.getIssuerDN())            .append(nl)
    buf.append("          This update: ").append(this.getThisUpdate())            .append(nl)
    buf.append("          Next update: ").append(this.getNextUpdate())            .append(nl)
    buf.append("  Signature Algorithm: ").append(this.getSigAlgName())            .append(nl)
    let sig: Array<Int8> = this.getSignature()
    buf.append("            Signature: ").append(            String(Hex.encode(sig, 0, 20))).append(nl)
    for (i in 0..sig.size) {
        if (i < sig.size - 20)            {
                buf.append("                       ").append(
                    String(Hex.encode(sig, i, 20))).append(nl) {
        }
        else            {
                buf.append("                       ").append(
                    String(Hex.encode(sig, i, sig.size - i))).append(nl);
            }
    }
    let extensions: Extensions = c.getExtensions()
    if (extensions != null)        {
            Enumeration e = extensions.oids();

            if (e.hasMoreElements())
            {
                buf.append("           Extensions: ").append(nl);
            }

            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier) e.nextElement();
                Extension ext = extensions.getExtension(oid);

                if (ext.getExtnValue() != null)
                {
                    byte[] octs = ext.getExtnValue().getOctets();
                    ASN1InputStream dIn = new ASN1InputStream(octs);
                    buf.append("                       critical(").append(
                        ext.isCritical()).append(") ");
                    try
                    {
                        if (oid == Extension.cRLNumber)
                        {
                            buf.append(
                                new CRLNumber(ASN1Integer.getInstance(
                                    dIn.readObject()).getPositiveValue()))
                                .append(nl);
                        }
                        else if (oid == Extension.deltaCRLIndicator)
                        {
                            buf.append(
                                "Base CRL: "
                                    + new CRLNumber(ASN1Integer.getInstance(
                                        dIn.readObject()).getPositiveValue()))
                                .append(nl);
                        }
                        else if (oid
                            .equals(Extension.issuingDistributionPoint))
                        {
                            buf.append(
                               IssuingDistributionPoint.getInstance(dIn.readObject())).append(nl);
                        }
                        else if (oid
                            .equals(Extension.cRLDistributionPoints))
                        {
                            buf.append(
                                CRLDistPoint.getInstance(dIn.readObject())).append(nl);
                        }
                        else if (oid == Extension.freshestCRL)
                        {
                            buf.append(
                                CRLDistPoint.getInstance(dIn.readObject())).append(nl);
                        }
                        else
                        {
                            buf.append(oid.getId());
                            buf.append(" value = ").append(
                                ASN1Dump.dumpAsString(dIn.readObject()))
                                .append(nl);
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
    let set: HashSet = getRevokedCertificates()
    if (set != null)        {
            Iterator it = set.iterator();
            while (it.hasNext())
            {
                buf.append(it.next());
                buf.append(nl) {
        ;
            }
    }
    return buf.toString()
    }

    public func isRevoked(cert: Certificate): Bool {
    if (!cert.getType().equals("X.509"))        {
            throw new IllegalArgumentException("X.509 CRL used with non X.509 Cert") {
    }
    let certs: Enumeration = c.getRevokedCertificateEnumeration()
    let caName: X500Name = c.getIssuer()
    if (certs.hasMoreElements())        {
            BigInteger serial = ((X509Certificate)cert).getSerialNumber();

            while (certs.hasMoreElements())
            {
                TBSCertList.CRLEntry entry = TBSCertList.CRLEntry.getInstance(certs.nextElement());

                if (isIndirect && entry.hasExtensions())
                {
                    Extension currentCaName = entry.getExtensions().getExtension(Extension.certificateIssuer);

                    if (currentCaName != null)
                    {
                        caName = X500Name.getInstance(GeneralNames.getInstance(currentCaName.getParsedValue()).getNames()[0].getName());
                    }
                }

                if (entry.getUserCertificate().hasValue(serial))
                {
                    X500Name issuer;

                    if (cert instanceof  BCX509Certificate)
                    {
                        try
                        {
                            issuer = X500Name.getInstance(((BCX509Certificate)cert).getIssuerX500Name().getEncoded());
                        }
                        catch (IOException e)
                        {
                            throw new IllegalArgumentException("Cannot process certificate: " + e.getMessage());
                        }
                    }
                    else
                    {
                        try
                        {
                            issuer = org.bouncycastle.asn1.x509.Certificate.getInstance(cert.getEncoded()).getIssuer();
                        }
                        catch (CertificateEncodingException e)
                        {
                            throw new IllegalArgumentException("Cannot process certificate: " + e.getMessage());
                        }
                    }

                    if (!caName == issuer) {
        return false;
                    }

                    return true;
                }
            }
    }
    return false
    }

}