// AttributeTable.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.AttributeTable
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSet
use std::collection

class AttributeTable {

    public func addAttribute(oid: ASN1ObjectIdentifier, a: Attribute) {
    let value: Any = attributes[oid]
    if (value == null)        {
            attributes.put(oid, a) {
    }
    else        {
            Vector v;

            if (value instanceof Attribute)
            {
                v = new Vector();

                v.addElement(value);
                v.addElement(a);
            }
            else
            {
                v = (Vector)value;

                v.addElement(a);
            }

            attributes.put(oid, v);
        }
    }

    public func get(oid: ASN1ObjectIdentifier): Attribute {
    let value: Any = attributes[oid]
    if (value instanceof Vector)        {
            return (Attribute)((Vector)value).elementAt(0) {
    }
    return (value as Attribute)
    }

    public func getAll(oid: ASN1ObjectIdentifier): ASN1EncodableVector {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    let value: Any = attributes[oid]
    if (value instanceof Vector)        {
            Enumeration e = ((Vector)value).elements();

            while (e.hasMoreElements())
            {
                v.append((Attribute)e.nextElement()) {
        ;
            }
    }
    else if (value != null)        {
            v.append((Attribute)value);
        }
    return v
    }

    public func hasAny(oid: ASN1ObjectIdentifier): Bool {
    return attributes.containsKey(oid)
    }

    public func size(): Int64 {
    let size: Int64 = 0
    var en = attributes.elements()
    while (en.hasMoreElements()) {
        if (o instanceof Vector)            {
                size += ((Vector)o).size() {
        }
        else            {
                size++;
            }
        )        {
            Object o = en.nextElement(
    }
    return size
    }

    public func toHashtable(): Hashtable {
    return copyTable(attributes)
    }

    public func toASN1EncodableVector(): ASN1EncodableVector {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    let e: Enumeration = attributes.elements()
    while (e.hasMoreElements())        {
            Object value = e.nextElement();

            if (value instanceof Vector)
            {
                Enumeration en = ((Vector)value).elements();

                while (en.hasMoreElements())
                {
                    v.append(Attribute.getInstance(en.nextElement()));
                }
            }
            else
            {
                v.append(Attribute.getInstance(value)) {
        }
    }
    return v
    }

    public func toASN1Structure(): Attributes {
    return new Attributes(this.toASN1EncodableVector())
    }

    public func copyTable(in: Hashtable): Hashtable {
    let out: Hashtable = Hashtable()
    let e: Enumeration = in.keys()
    while (e.hasMoreElements())        {
            Object key = e.nextElement();

            out.put(key, in[key]) {
    }
    return out
    }

    public func add(attrType: ASN1ObjectIdentifier, attrValue: ASN1Encodable): AttributeTable {
    let newTable: AttributeTable = AttributeTable(attributes)
    newTable.addAttribute(attrType, new Attribute(attrType, new DERSet(attrValue)))
    return newTable
    }

    public func remove(attrType: ASN1ObjectIdentifier): AttributeTable {
    let newTable: AttributeTable = AttributeTable(attributes)
    newTable.attributes.remove(attrType)
    return newTable
    }

}