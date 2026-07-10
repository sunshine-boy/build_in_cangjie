// ERSEvidenceRecordSelector.cj — 自动翻译
// 源: org.bouncycastle.tsp.ers.ERSEvidenceRecordSelector
// 模块: bouncycastle::tsp::ers

use bouncycastle::util::Selector
use std::collection

class ERSEvidenceRecordSelector {

    public func getData(): ERSData {
    return data
    }

    public func match(obj: Any): Bool {
    try        {
            if (((ERSEvidenceRecord)obj).isContaining(data, date))
            {
                try
                {
                    ((ERSEvidenceRecord)obj).validatePresent(data, date);

                    return true;
                }
                catch (Exception e)
                {
                    return false;
                }
            }

            return false;
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func clone(): Any {
    return this
    }

}