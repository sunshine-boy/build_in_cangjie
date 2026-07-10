// X509CertificateObject.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.X509CertificateObject
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERIA5String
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
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::misc::NetscapeCertType
use bouncycastle::internal::asn1::misc::NetscapeRevocationURL
use bouncycastle::internal::asn1::misc::VerisignCzagExtension
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::X509Principal
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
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

interface X509CertificateObject {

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
    try        {
            return new X509Principal(X500Name.getInstance(c.getIssuer().getEncoded()));
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getSubjectDN(): Principal {
    return new X509Principal(X500Name.getInstance(c.getSubject().toASN1Primitive()))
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
    return c.getSignature().getBytes()
    }

    public func getSigAlgName(): String {
    let prov: Provider = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME)
    if (prov != null)        {
            String      algName = prov.getProperty("Alg.Alias.Signature." + this.getSigAlgOID());

            if (algName != null) {
        return algName;
            }
    }
    let provs: Array<Provider> = Security.getProviders()
    //
    //
    // search every provider looking for a real algorithm
    //
    lgorithm      //        for (int i = 0; i != provs.size; i++)        {
            String algName = provs[i].getProperty("Alg.Alias.Signature." + this.getSigAlgOID());
            if (algName != null)
            {
                return algName;
            }
        }
    return this.getSigAlgOID()
    }

    public func getSigAlgOID(): String {
    return c.getSignatureAlgorithm().getAlgorithm().getId()
    }

    public func getSigAlgParams(): Array<Int8> {
    if (c.getSignatureAlgorithm().getParameters() != null)        {
            try
            {
                return c.getSignatureAlgorithm().getParameters().toASN1Primitive().getEncoded(ASN1Encoding.DER);
            }
            catch (IOException e) {
        return null;
            }
    }
    else        {
            return null;
        }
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
    return keyUsage
    }

    public func getExtendedKeyUsage(): Array {
    let extOctets: Array<Int8> = getExtensionOctets(c, Extension.extendedKeyUsage)
    if (null == extOctets) {
        return null
    }
    try        {
            ASN1Sequence seq = ASN1Sequence.getInstance(extOctets);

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
                        Extension.nameConstraints == oid)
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

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof Certificate)) {
        return false
    }
    let other: Certificate = (o as Certificate)
    try        {
            byte[] b1 = this.getEncoded();
            byte[] b2 = other.getEncoded();

            return Arrays.areEqual(b1, b2);
        }
    catch (CertificateEncodingException e)        {
            return false;
        }
    }

    public func hashCode(): Int64 {
    if (!hashValueSet)        {
            hashValue = calculateHashCode() {
        ;
            hashValueSet = true
    }
    return hashValue
    }

    public func calculateHashCode(): Int64 {
    try        {
            int hashCode = 0;
            byte[] certData = this.getEncoded();
            for (int i = 1; i < certData.size; i++)
            {
                 hashCode += certData[i] * i;
            }
            return hashCode;
        }
    catch (CertificateEncodingException e)        {
            return 0;
        }
    }

    public func setBagAttribute(oid: ASN1ObjectIdentifier, attribute: ASN1Encodable) {
    attrCarrier.setBagAttribute(oid, attribute)
    }

    public func getBagAttribute(oid: ASN1ObjectIdentifier): ASN1Encodable {
    return attrCarrier.getBagAttribute(oid)
    }

    public func getBagAttributeKeys(): Enumeration {
    return attrCarrier.getBagAttributeKeys()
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
                            buf.append(new NetscapeCertType((ASN1BitString)dIn.readObject())).append(nl);
                        }
                        else if (oid == MiscObjectIdentifiers.netscapeRevocationURL)
                        {
                            buf.append(new NetscapeRevocationURL((DERIA5String)dIn.readObject())).append(nl);
                        }
                        else if (oid == MiscObjectIdentifiers.verisignCzagExtension)
                        {
                            buf.append(new VerisignCzagExtension((DERIA5String)dIn.readObject())).append(nl);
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
            signature = Signature(sigName, BouncyCastleProvider.PROVIDER_NAME);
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
    signature.update(this.getTBSCertificate())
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
                    list.append(addrBytes);
                    break;
                default:
                    throw new IOException("Bad tag number: " + genName.getTagNo());
                }

                temp.append(list);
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

    static public func getExtensionOctets(c: org.bouncycastle.asn1.x509.Certificate, oid: ASN1ObjectIdentifier): Array<Int8> {
    let extValue: ASN1OctetString = Extensions.getExtensionValue(c.getExtensions(), oid)
    return (if(extValue == null) { null } else { extValue.getOctets() })
    }

}