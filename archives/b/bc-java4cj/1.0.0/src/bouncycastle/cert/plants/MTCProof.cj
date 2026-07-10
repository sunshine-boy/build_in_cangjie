// MTCProof.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCProof
// 模块: bouncycastle::cert::plants

use std::collection
use std::io

class MTCProof {

    public func encode(): Array<Int8> {
    let baos: ByteArrayOutputStream = ByteArrayOutputStream()
    baos.write(extensionsWire)
    MTCEncoding.writeUint48(baos, start)
    MTCEncoding.writeUint48(baos, end)
    if (inclusionProof.size > 0xFFFF)        {
            throw new IOException("inclusion_proof too long: " + inclusionProof.size) {
    }
    MTCEncoding.writeUint16(baos, inclusionProof.size)
    baos.write(inclusionProof)
    let sigsBaos: ByteArrayOutputStream = ByteArrayOutputStream()
    while (byte[] signature = sig.getSignature()) {
        throw IOException("Invalid cosigner_id length: " + cosignerId.size)
        }
            if (signature.size > 0xFFFF)
            {                throw new IOException("Signature too long: " + signature.size)
        }

            sigsBaos.write(cosignerId.size);
            sigsBaos.write(cosignerId);
            MTCEncoding.writeUint16(sigsBaos, signature.size);
            sigsBaos.write(signature)
        if (cosignerId.size < 1 || cosignerId.size > 255
    }
    let sigsBytes: Array<Int8> = sigsBaos.toByteArray()
    if (sigsBytes.size > 0xFFFF)        {
            throw new IOException("signatures total length too long: " + sigsBytes.size) {
    }
    MTCEncoding.writeUint16(baos, sigsBytes.size)
    baos.write(sigsBytes)
    return baos.toByteArray()
    }

    public func getStart(): Int64 {
    return start
    }

    public func getEnd(): Int64 {
    return end
    }

    public func getInclusionProof(): Array<Int8> {
    return inclusionProof.clone()
    }

    public func getSignatures(): MTCSignature {
    return signatures
    }

    public func getExtensions(): MerkleTreeCertEntryExtension {
    return extensions
    }

    public func getExtensionsWire(): Array<Int8> {
    return extensionsWire.clone()
    }

    public func getHashList(hashSize: Int64): Array<Int8> {
    if (inclusionProof.size % hashSize != 0)        {
            throw new IllegalArgumentException("Inclusion proof length not a multiple of hash size") {
    }
    let list: Array<Int8> = ArrayList(inclusionProof.size / hashSize)
    for (i in 0..inclusionProof.size) {
        let hash: Array<Int8> = Array<Int8>(hashSize)
        Array::copyOf(inclusionProof,  hashSize)
        list.append(hash)
    }
    return list
    }

    static public func compareCosignerIds(a: Array<Int8>, b: Array<Int8>): Int64 {
    if (a.size != b.size) {
        return (if(a.size < b.size) { -1 } else { 1 })
    }
    for (i in 0..a.size) {
        let diff: Int64 = (a[i] & 0xFF) - (b[i] & 0xFF)
        if (diff != 0) {
            return diff
        }
    }
    return 0
    }

    static public func checkExtensionOrder(exts: MerkleTreeCertEntryExtension) {
    let prev: Int64 = -1
    while (if (type == prev)
            {
                throw new IllegalArgumentException(
                    "Duplicate extension_type in MTCProof.extensions: " + type)) {
        throw Error("MTCProof.extensions not in ascending order by extension_type")
        }
            prev = type
        }
            if (type < prev
    }
    }

    static public func checkSignatureOrder(sigs: MTCSignature) {
    var prev: Array<Int8>? = null
    while (if (prev != null)
            {
                int cmp = compareCosignerIds(prev, id)) {
        throw Error("Duplicate cosigner_id in MTCProof.signatures")
        }
                if (cmp > 0)
                {                    throw new IllegalArgumentException("MTCProof.signatures not in canonical order")
        }
            }
            prev = id
        if (cmp == 0
    }
    }

    static public func encodeExtensionsWire(exts: MerkleTreeCertEntryExtension): Array<Int8> {
    let body: ByteArrayOutputStream = ByteArrayOutputStream()
    while (byte[] data = ext.getExtensionData()) {
        body.write(data)
        MTCEncoding.writeUint16(body, data.size
    }
    let bodyBytes: Array<Int8> = body.toByteArray()
    if (bodyBytes.size > 0xFFFF)        {
            throw new IOException("extensions total length too long: " + bodyBytes.size) {
    }
    let wire: ByteArrayOutputStream = ByteArrayOutputStream()
    MTCEncoding.writeUint16(wire, bodyBytes.size)
    wire.write(bodyBytes)
    return wire.toByteArray()
    }

    static public func parseExtensions(data: Array<Int8>): MerkleTreeCertEntryExtension {
    let in: ByteArrayInputStream = ByteArrayInputStream(data)
    let exts: MerkleTreeCertEntryExtension = ArrayList()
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
                throw new IOException("Duplicate extension_type in MTCProof.extensions: " + extType);
            }
            if (extType < prevType)
            {
                throw new IOException("MTCProof.extensions not in ascending order by extension_type");
            }
            exts.append(new MerkleTreeCertEntryExtension(extType, extData)) {
        prevType = extType
    }
    return exts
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