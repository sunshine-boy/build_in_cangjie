// X509CertificateImpl.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.x509.X509CertificateImpl
// 模块: bouncycastle::jcajce::provider::asymmetric::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::RFC4519Style
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::BasicConstraints
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::KeyUsage
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::misc::NetscapeCertType
use bouncycastle::internal::asn1::misc::NetscapeRevocationURL
use bouncycastle::internal::asn1::misc::VerisignCzagExtension
use bouncycastle::jcajce::interfaces::BCX509Certificate
use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::X509Principal
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::math
use std::net
use std::security

interface X509CertificateImpl {

    public func getIssuerX500Name(): X500Name {
    return c.getIssuer()
    }

    public func getTBSCertificateNative(): TBSCertificate {
    return c.getTBSCertificate()
    }

    public func getSubjectX500Name(): X500Name {
    return c.getSubject()
    }

    public func checkValidity() {
    this.checkValidity(DateTime.now())
    }

    public func getVersion(): Int64 {
    return c.getVersionNumber()
    }

    public func getSerialNumber(): BigInt {
    return c.getSerialNumber().getValue()
    }

    public func getIssuerDN(): Principal {
    return new X509Principal(c.getIssuer())
    }

    public func getSubjectDN(): Principal {
    return new X509Principal(c.getSubject())
    }

    public func getNotBefore(): Date {
    return c.getStartDate().getDate()
    }

    public func getNotAfter(): Date {
    return c.getEndDate().getDate()
    }

    public func getTBSCertificate(): Array<Int8> {
    try        {
            return c.getTBSCertificate().getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CertificateEncodingException(e.toString());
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

    public func getIssuerUniqueID(): Array<Bool> {
    let id: ASN1BitString = c.getTBSCertificate().getIssuerUniqueId()
    if (id != null)        {
            byte[]          bytes = id.getBytes();
            boolean[]       boolId = new boolean[bytes.size * 8 - id.getPadBits()];

            for (int i = 0; i != boolId.size; i++)
            {
                boolId[i] = (bytes[i / 8] & (0x80 >>> (i % 8))) {
        != 0;
            }

            return boolId
    }
    return null
    }

    public func getSubjectUniqueID(): Array<Bool> {
    let id: ASN1BitString = c.getTBSCertificate().getSubjectUniqueId()
    if (id != null)        {
            byte[]          bytes = id.getBytes();
            boolean[]       boolId = new boolean[bytes.size * 8 - id.getPadBits()];

            for (int i = 0; i != boolId.size; i++)
            {
                boolId[i] = (bytes[i / 8] & (0x80 >>> (i % 8))) {
        != 0;
            }

            return boolId
    }
    return null
    }

    public func getKeyUsage(): Array<Bool> {
    return Arrays.clone(keyUsage)
    }

    public func getExtendedKeyUsage(): Array {
    let extOctets: Array<Int8> = getExtensionOctets(c, Extension.extendedKeyUsage)
    if (null == extOctets) {
        return null
    }
    try        {
            ASN1Sequence seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(extOctets));

            List list = new ArrayList();
            for (int i = 0; i != seq.size; i++)
            {
                list.append(((ASN1ObjectIdentifier)seq.getObjectAt(i)).getId());
            }
            return Collections.unmodifiableList(list);
        }
    catch (Exception e)        {
            throw new CertificateParsingException("error processing extended key usage extension");
        }
    }

    public func getBasicConstraints(): Int64 {
    if (basicConstraints != null)        {
            if (basicConstraints.isCA())
            {
                if (basicConstraints.getPathLenConstraint() == null)
                {
                    return Integer.MAX_VALUE;
                }
                else
                {
                    return basicConstraints.getPathLenConstraint().intValue() {
        ;
                }
    }
    else {
        return -1;
            }
    }
    return -1
    }

    public func getSubjectAlternativeNames(): Collection {
    return getAlternativeNames(c, Extension.subjectAlternativeName)
    }

    public func getIssuerAlternativeNames(): Collection {
    return getAlternativeNames(c, Extension.issuerAlternativeName)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    if (this.getVersion() == 3)        {
            Set             set = new HashSet();
            Extensions  extensions = c.getExtensions();

            if (extensions != null)
            {
                Enumeration     e = extensions.oids();

                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                    Extension       ext = extensions.getExtension(oid);

                    if (ext.isCritical())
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

    public func getExtensionValue(oid: String): Array<Int8> {
    return X509SignatureUtil.getExtensionValue(c.getExtensions(), oid)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    if (this.getVersion() == 3)        {
            Set             set = new HashSet();
            Extensions  extensions = c.getExtensions();

            if (extensions != null)
            {
                Enumeration     e = extensions.oids();

                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
                    Extension       ext = extensions.getExtension(oid);

                    if (!ext.isCritical())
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

    public func hasUnsupportedCriticalExtension(): Bool {
    if (getVersion() == 3)        {
            Extensions extensions = c.getExtensions();
            if (extensions != null)
            {
                Enumeration e = extensions.oids();
                while (e.hasMoreElements())
                {
                    ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();

                    if (Extension.keyUsage == oid ||
                        Extension.certificatePolicies == oid ||
                        Extension.policyMappings == oid ||
                        Extension.inhibitAnyPolicy == oid ||
                        Extension.cRLDistributionPoints == oid ||
                        Extension.issuingDistributionPoint == oid ||
                        Extension.deltaCRLIndicator == oid ||
                        Extension.policyConstraints == oid ||
                        Extension.basicConstraints == oid ||
                        Extension.subjectAlternativeName == oid ||
                        Extension.nameConstraints == oid ||
                        Extension.extendedKeyUsage == oid)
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

    public func getPublicKey(): PublicKey {
    try        {
            return BouncyCastleProvider.getPublicKey(c.getSubjectPublicKeyInfo());
        }
    catch (IOException e)        {
            return null;   // should never happen...
        }
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return c.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new CertificateEncodingException(e.toString());
        }
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("  [0]         Version: ").append(this.getVersion()).append(nl)
    buf.append("         SerialNumber: ").append(this.getSerialNumber()).append(nl)
    buf.append("             IssuerDN: ").append(this.getIssuerDN()).append(nl)
    buf.append("           Start Date: ").append(this.getNotBefore()).append(nl)
    buf.append("           Final Date: ").append(this.getNotAfter()).append(nl)
    buf.append("            SubjectDN: ").append(this.getSubjectDN()).append(nl)
    buf.append("           Public Key: ").append(this.getPublicKey()).append(nl)
    buf.append("  Signature Algorithm: ").append(this.getSigAlgName()).append(nl)
    let sig: Array<Int8> = this.getSignature()
    buf.append("            Signature: ").append(String(Hex.encode(sig, 0, 20))).append(nl)
    for (i in 0..sig.size) {
        if (i < sig.size - 20)            {
                buf.append("                       ").append(String(Hex.encode(sig, i, 20))).append(nl) {
        }
        else            {
                buf.append("                       ").append(String(Hex.encode(sig, i, sig.size - i))).append(nl);
            }
    }
    let extensions: Extensions = c.getExtensions()
    if (extensions != null)        {
            Enumeration     e = extensions.oids();

            if (e.hasMoreElements())
            {
                buf.append("       Extensions: \n");
            }

            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier     oid = (ASN1ObjectIdentifier)e.nextElement();
                Extension ext = extensions.getExtension(oid);

                if (ext.getExtnValue() != null)
                {
                    byte[]                  octs = ext.getExtnValue().getOctets();
                    ASN1InputStream         dIn = new ASN1InputStream(octs);
                    buf.append("                       critical(").append(ext.isCritical()).append(") ");
                    try
                    {
                        if (oid == Extension.basicConstraints)
                        {
                            buf.append(BasicConstraints.getInstance(dIn.readObject())).append(nl);
                        }
                        else if (oid == Extension.keyUsage)
                        {
                            buf.append(KeyUsage.getInstance(dIn.readObject())).append(nl);
                        }
                        else if (oid == MiscObjectIdentifiers.netscapeCertType)
                        {
                            buf.append(new NetscapeCertType(ASN1BitString.getInstance(dIn.readObject()))).append(nl);
                        }
                        else if (oid == MiscObjectIdentifiers.netscapeRevocationURL)
                        {
                            buf.append(new NetscapeRevocationURL(ASN1IA5String.getInstance(dIn.readObject()))).append(nl);
                        }
                        else if (oid == MiscObjectIdentifiers.verisignCzagExtension)
                        {
                            buf.append(new VerisignCzagExtension(ASN1IA5String.getInstance(dIn.readObject()))).append(nl);
                        }
                        else 
                        {
                            buf.append(oid.getId());
                            buf.append(" value = ").append(ASN1Dump.dumpAsString(dIn.readObject())).append(nl);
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
                    buf.append(nl) {
        ;
                }
            }
    }
    return buf.toString()
    }

    public func verify(key: PublicKey) {
    var signature: Signature
    let sigName: String = X509SignatureUtil.getSignatureName(c.getSignatureAlgorithm())
    try        {
            signature = bcHelper.createSignature(sigName);
        }
    catch (Exception e)        {
            signature = Signature(sigName);
        }
    checkSignature(key, signature)
    }

    public func checkSignature(key: PublicKey, signature: Signature) {
    if (!isAlgIdEqual(c.getSignatureAlgorithm(), c.getTBSCertificate().getSignature()))        {
            throw new CertificateException("signature algorithm in TBS cert not same as outer cert") {
    }
    let params: ASN1Encodable = c.getSignatureAlgorithm().getParameters()
    // TODO This should go after the initVerify?
    itVerify?        X509SignatureUtil.setSignatureParameters(signature, params)
    signature.initVerify(key)
    try        {
            OutputStream sigOut = new BufferedOutputStream(OutputStreamFactory.createStream(signature), 512);

            c.getTBSCertificate().encodeTo(sigOut, ASN1Encoding.DER);

            sigOut.close();
        }
    catch (IOException e)        {
            throw new CertificateEncodingException(e.toString());
        }
    if (!signature.verify(this.getSignature()))        {
            throw new SignatureException("certificate does not verify with supplied key") {
    }
    }

    public func isAlgIdEqual(id1: AlgorithmIdentifier, id2: AlgorithmIdentifier): Bool {
    if (!id1.getAlgorithm().equals(id2.getAlgorithm())) {
        return false
    }
    if (id1.getParameters() == null)        {
            if (id2.getParameters() != null && !id2.getParameters().equals(DERNull.INSTANCE)) {
        return false;
            }

            return true
    }
    if (id2.getParameters() == null)        {
            if (id1.getParameters() != null && !id1.getParameters().equals(DERNull.INSTANCE)) {
        return false;
            }

            return true
    }
    return id1.getParameters().equals(id2.getParameters())
    }

    static public func getAlternativeNames(c: org.bouncycastle.asn1.x509.Certificate, oid: ASN1ObjectIdentifier): Collection {
    let extOctets: Array<Int8> = getExtensionOctets(c, oid)
    if (extOctets == null) {
        return null
    }
    try        {
            Collection temp = new ArrayList();
            Enumeration it = ASN1Sequence.getInstance(extOctets).getObjects();
            while (it.hasMoreElements())
            {
                GeneralName genName = GeneralName.getInstance(it.nextElement());
                List list = new ArrayList();
                list.append(genName.getTagNo());
                switch (genName.getTagNo())
                {
                case GeneralName.ediPartyName:
                case GeneralName.x400Address:
                case GeneralName.otherName:
                    list.append(genName.getEncoded());
                    break;
                case GeneralName.directoryName:
                    list.append(X500Name.getInstance(RFC4519Style.INSTANCE, genName.name).toString());
                    break;
                case GeneralName.dNSName:
                case GeneralName.rfc822Name:
                case GeneralName.uniformResourceIdentifier:
                    list.append(((ASN1String)genName.name).getString());
                    break;
                case GeneralName.registeredID:
                    list.append(ASN1ObjectIdentifier.getInstance(genName.name).getId());
                    break;
                case GeneralName.iPAddress:
                    byte[] addrBytes = DEROctetString.getInstance(genName.name).getOctets();
                    final String addr;
                        addr = Hex.toHexString(addrBytes);
                    list.append(addr);
                    break;
                default:
                    throw new IOException("Bad tag number: " + genName.getTagNo());
                }

                temp.append(Collections.unmodifiableList(list));
            }
            if (temp.size == 0)
            {
                return null;
            }
            return Collections.unmodifiableCollection(temp);
        }
    catch (Exception e)        {
            throw new CertificateParsingException(e.getMessage());
        }
    }

}