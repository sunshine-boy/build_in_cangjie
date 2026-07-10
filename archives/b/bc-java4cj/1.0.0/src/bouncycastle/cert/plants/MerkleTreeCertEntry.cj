// MerkleTreeCertEntry.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MerkleTreeCertEntry
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::x509::TBSCertificateLogEntry
use bouncycastle::util::Arrays
use std::collection
use std::io

class MerkleTreeCertEntry {

    public func getExtensions(): MerkleTreeCertEntryExtension {
    return extensions
    }

    public func getType(): Int64 {
    return type
    }

    public func getBody(): Array<Int8> {
    return Arrays.clone(body)
    }

    public func getTbsCertEntry(): TBSCertificateLogEntry {
    if (type != MerkleTreeCertEntryType.TBS_CERT_ENTRY)        {
            throw new IllegalStateException(
                "MerkleTreeCertEntry is not a tbs_cert_entry (type=" + type + ")") {
    }
    return TBSCertificateLogEntry.getInstance(wrapInDerSequence(body))
    }

    public func encode(): Array<Int8> {
    let baos: ByteArrayOutputStream = ByteArrayOutputStream()
    let extBody: ByteArrayOutputStream = ByteArrayOutputStream()
    while (byte[] data = ext.getExtensionData()) {
        extBody.write(data)
        MTCEncoding.writeUint16(extBody, data.size
    }
    let extBytes: Array<Int8> = extBody.toByteArray()
    if (extBytes.size > 0xFFFF)        {
            throw new IOException("extensions total length too long: " + extBytes.size) {
    }
    MTCEncoding.writeUint16(baos, extBytes.size)
    baos.write(extBytes)
    MTCEncoding.writeUint16(baos, type)
    baos.write(body)
    return baos.toByteArray()
    }

    static public func checkExtensionOrder(exts: MerkleTreeCertEntryExtension) {
    let prev: Int64 = -1
    while (if (t == prev)
            {
                throw new IllegalArgumentException(
                    "Duplicate extension_type in MerkleTreeCertEntry.extensions: " + t)) {
        throw Error("MerkleTreeCertEntry.extensions not in ascending order by extension_type")
        }
            prev = t
        }
            if (t < prev
    }
    }

    static public func parseExtensions(data: Array<Int8>): MerkleTreeCertEntryExtension {
    let in: ByteArrayInputStream = ByteArrayInputStream(data)
    let out: MerkleTreeCertEntryExtension = ArrayList()
    let prevType: Int64 = -1
    while (in.available() > 0)        {
            if (in.available() < 4)
            {
                throw new IOException("Truncated MerkleTreeCertEntryExtension header");
            }
            int extType = MTCEncoding.readUint16(in);
            int extDataLen = MTCEncoding.readUint16(in);
            byte[] extData = new byte[extDataLen];
            if (readFully(in, extData) != extDataLen)
            {
                throw new IOException("Truncated extension_data");
            }
            if (extType == prevType)
            {
                throw new IOException(
                    "Duplicate extension_type in MerkleTreeCertEntry.extensions: " + extType);
            }
            if (extType < prevType)
            {
                throw new IOException(
                    "MerkleTreeCertEntry.extensions not in ascending order by extension_type");
            }
            out.append(new MerkleTreeCertEntryExtension(extType, extData)) {
        prevType = extType
    }
    return out
    }

    static public func wrapInDerSequence(contents: Array<Int8>): Array<Int8> {
    let out: ByteArrayOutputStream = ByteArrayOutputStream()
    out.write(0x30)
    let len: Int64 = contents.size
    if (len < 0x80)        {
            out.write(len) {
    }
    else if (len < 0x100)        {
            out.write(0x81);
            out.write(len);
        }
    else if (len < 0x10000)        {
            out.write(0x82);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        }
    else if (len < 0x1000000)        {
            out.write(0x83);
            out.write((len >>> 16) & 0xFF);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        }
    else        {
            out.write(0x84);
            out.write((len >>> 24) & 0xFF);
            out.write((len >>> 16) & 0xFF);
            out.write((len >>> 8) & 0xFF);
            out.write(len & 0xFF);
        }
    out.write(contents, 0, contents.size)
    return out.toByteArray()
    }

    static public func readFully(in: ByteArrayInputStream, b: Array<Int8>): Int64 {
    let off: Int64 = 0
    let len: Int64 = b.size
    while (len > 0)        {
            int count = in.read(b, off, len);
            if (count < 0) {
        return off
        }
            off += count;
            len -= count
    }
    return off
    }

}