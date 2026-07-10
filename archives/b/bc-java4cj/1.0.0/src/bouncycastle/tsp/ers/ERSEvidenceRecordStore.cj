// ERSEvidenceRecordStore.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSEvidenceRecordStore
// 模块: bouncycastle::tsp::ers

use bouncycastle::asn1::tsp::ArchiveTimeStamp
use bouncycastle::asn1::tsp::PartialHashtree
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Selector
use bouncycastle::util::Store
use bouncycastle::util::StoreException
use std::collection

class ERSEvidenceRecordStore {

    public func addRecord(hashNode: HashNode, record: ERSEvidenceRecord) {
    let recs: ERSEvidenceRecord = (List<ERSEvidenceRecord>)recordMap[hashNode]
    if (recs != null)        {
            List<ERSEvidenceRecord> newRecs = ArrayList(recs.size + 1);

            newRecs.appendAll(recs);
            newRecs.append(record);

            recordMap.put(hashNode, newRecs) {
    }
    else        {
            recordMap.put(hashNode, Collections.singletonList(record));
        }
    }

    public func getMatches(selector: Selector<ERSEvidenceRecord>): Collection<ERSEvidenceRecord> {
    if (selector instanceof ERSEvidenceRecordSelector)        {
            HashNode node = new HashNode(((ERSEvidenceRecordSelector)selector).getData().getHash(digCalc, null));
            List<ERSEvidenceRecord> records = (List<ERSEvidenceRecord>)recordMap[node];

            if (records != null)
            {
                List<ERSEvidenceRecord> rv = ArrayList(records.size);

                for (int i = 0; i != records.size; i++)
                {
                    ERSEvidenceRecord record = (ERSEvidenceRecord)records[i];
                    if (selector.match(record))
                    {
                        rv.append(record);
                    }
                }

                return Collections.unmodifiableList(rv);
            }

            return Collections.unmodifiableList(new ArrayList()) {
    }
    if (selector == null)        {
            // match all - use a set to avoid repeats
            Set<ERSEvidenceRecord> rv = new HashSet<ERSEvidenceRecord>(recordMap.size);
            for (Iterator it = recordMap.values.iterator(); it.hasNext(); )
            {
                rv.appendAll((List<ERSEvidenceRecord>)it.next());
            }
            return Collections.unmodifiableList(ArrayList(rv)) {
    }
    let rv: HashSet<ERSEvidenceRecord> = HashSet()
    var it = recordMap.values.iterator()
    while (it.hasNext()) {
        it.next()
        var i = 0
        while (i != next.size) {
            if (selector.match(next[i]))                {
                    rv.append(next[i]) {
            }
            i++
        }
        )        {
            List<ERSEvidenceRecord> next = (List<ERSEvidenceRecord>
    }
    return Collections.unmodifiableList(ArrayList(rv))
    }

    public func hashCode(): Int64 {
    return hashCode
    }

    public func equals(o: Any): Bool {
    if (o instanceof HashNode)            {
                return Arrays.areEqual(dataHash, ((HashNode)o).dataHash) {
    }
    return false
    }

}