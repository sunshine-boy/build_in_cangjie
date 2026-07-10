// PKCS12BagAttributeCarrierImpl.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.PKCS12BagAttributeCarrierImpl
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::DERBMPString
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use std::collection
use std::io

interface PKCS12BagAttributeCarrierImpl {

    public func setBagAttribute(oid: ASN1ObjectIdentifier, attribute: ASN1Encodable) {
    if (pkcs12Attributes.containsKey(oid))        {                           // preserve original ordering
            pkcs12Attributes.put(oid, attribute) {
    }
    else        {
            pkcs12Attributes.put(oid, attribute);
            pkcs12Ordering.addElement(oid);
        }
    }

    public func getBagAttribute(oid: ASN1ObjectIdentifier): ASN1Encodable {
    return (pkcs12Attributes[oid] as ASN1Encodable)
    }

    public func getBagAttributeKeys(): Enumeration {
    return pkcs12Ordering.elements()
    }

    public func hasFriendlyName(): Bool {
    let friendlyNameAttr: ASN1Encodable = getBagAttribute(PKCSObjectIdentifiers.pkcs_9_at_friendlyName)
    return friendlyNameAttr != null
    }

    public func setFriendlyName(friendlyName: String) {
    let customFriendlyName: ASN1Encodable = DERBMPString(friendlyName)
    this.setBagAttribute(PKCSObjectIdentifiers.pkcs_9_at_friendlyName, customFriendlyName)
    }

    public func writeObject(out: ObjectOutputStream) {
    if (pkcs12Ordering.size == 0)        {
            out.writeObject(new Hashtable());
            out.writeObject(new Vector()) {
    }
    else        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            ASN1OutputStream aOut = ASN1OutputStream.create(bOut);

            Enumeration e = this.getBagAttributeKeys();
            while (e.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(e.nextElement());

                aOut.writeObject(oid);
                aOut.writeObject((ASN1Encodable)pkcs12Attributes[oid]);
            }

            out.writeObject(bOut.toByteArray());
        }
    }

    public func readObject(in: ObjectInputStream) {
    let obj: Any = in.readObject()
    if (obj instanceof Hashtable)        {
            this.pkcs12Attributes = (Hashtable)obj;
            this.pkcs12Ordering = (Vector)in.readObject() {
    }
    else        {
            ASN1InputStream aIn = new ASN1InputStream((byte[])obj);

            ASN1ObjectIdentifier    oid;

            while ((oid = (ASN1ObjectIdentifier)aIn.readObject()) != null)
            {
                this.setBagAttribute(oid, aIn.readObject());
            }
        }
    }

}