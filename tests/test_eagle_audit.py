import re,unittest
from core.proof import clean
from core.report import Report,to_english
BANGLA=r"\b(pray|chhoto|ashe|peyeche|thaklo|banano|mucha|poriborton|baki|cholbe|agei|purono|felo|muchbe|moddhe|ferot|khali|kichu|khula|uddhar|ekhono|baire|pai|hole|kintu|mile|newa|ekhon|atke|barano|jachai|pathano|korbe|notun|majher|sathe|dile|theke|jekhane|themeche|lomba|ekbar|onner|proman|mane|thakleo|nao|nischit|nije|shudhu|porikkhar|somadhan|bhull|somoy|laglo|osommpurno|chalao|batill|hoise|ache|nai|pawa|khola|thik|dekho|hobe|jabe|sob|kono|abar|shuru|shesh|gor|ager|lagbe|koro|rakho|dao|gulo|somossa|porichito)\b"
SAMPLES=["Full scan: pray 300+ request jabe, chhoto hosting-e WAF trigger hote pare",
 "crt.sh theke data ashe nai, common list diye check hobe","Kono missing nai, ager sector gula sob data peyeche",
 "Majher sector file mucha hoise: 5 ta, shudhu combined report thaklo","Kono poriborton nai",
 "Theme gelo. Abar Full Scan dile jekhane themeche sekhan theke resume hobe","FULL SCAN SHESH",
 "Purono report muche felo (shudhu latest thakbe)","Sob report trash e jabe, 3 din por auto muchbe",
 "Trash khali, ferot anar kichu nai","Browser e khula hoise","Download folder pai nai",
 "guided: token lomba kina, ekbar use, guess kora hoy na","header e proman nai; verify koro",
 "WAF thakleo app-level fix lagbe","Price DB theke nao; client value trust koro na",
 "B account A-er object pay nai","private content kina nischit na"]
class Eagle(unittest.TestCase):
    def test_proof_english(self):
        out=" ".join(clean(SAMPLES))
        self.assertIsNone(re.search(BANGLA,out,re.I),out)
    def test_client_english(self):
        out=" ".join(to_english(s) for s in SAMPLES)
        self.assertIsNone(re.search(BANGLA,out,re.I),out)
if __name__=="__main__": unittest.main()
