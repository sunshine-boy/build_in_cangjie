// ProposalOrRef.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.ProposalOrRef
// 模块: bouncycastle::mls::codec

use std::io

class ProposalOrRef {

    public func getType(): ProposalOrRefType {
    return type
    }

    public func getProposal(): Proposal {
    return proposal
    }

    public func getReference(): Array<Int8> {
    return reference
    }

    static public func forRef(ref: Array<Int8>): ProposalOrRef {
    return ProposalOrRef(ProposalOrRefType.REFERENCE, null, ref)
    }

    static public func forProposal(proposal: Proposal): ProposalOrRef {
    return ProposalOrRef(ProposalOrRefType.PROPOSAL, proposal, null)
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(type)
    match (type)        {
        case PROPOSAL:
            stream.write(proposal);
            break;
        case REFERENCE:
            stream.writeOpaque(reference) {
    }
    }

}