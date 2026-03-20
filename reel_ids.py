import subprocess
import numpy as np
import torch
import torch.nn as nn
import joblib
from transformers import BertModel, BertTokenizer
from lime.lime_text import LimeTextExplainer

# =====================================================
# CONFIG
# =====================================================

INTERFACE = "4"
MIN_PKTS = 15
WINDOW_TIME = 3
CONF_THRESHOLD = 0.95
NUM_FEATURES = 25

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")

# =====================================================
# LOAD SCALER + LABEL ENCODER
# =====================================================

scaler = joblib.load("scaler_new.pkl")
le = joblib.load("label_encoder_new.pkl")

CLASS_NAMES = list(le.classes_)
NUM_CLASSES = len(CLASS_NAMES)

print("Classes:", CLASS_NAMES)

# =====================================================
# LOAD BERT
# =====================================================

tokenizer = BertTokenizer.from_pretrained("bert-base-uncased")

bert = BertModel.from_pretrained("bert-base-uncased").to(DEVICE)
bert.eval()

# =====================================================
# LOAD MLP MODEL
# =====================================================

class MLP(nn.Module):

    def __init__(self, input_dim=768, num_classes=NUM_CLASSES):
        super().__init__()

        self.net = nn.Sequential(

            nn.Linear(input_dim,512),
            nn.BatchNorm1d(512),
            nn.ReLU(),
            nn.Dropout(0.4),

            nn.Linear(512,256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Dropout(0.3),

            nn.Linear(256,num_classes)

        )

    def forward(self,x):
        return self.net(x)

model = MLP().to(DEVICE)

model.load_state_dict(
    torch.load("mlp_best_new.pt",map_location=DEVICE)
)

model.eval()

print("Model loaded successfully")

# =====================================================
# BERT EMBEDDING
# =====================================================

def get_embedding(text):

    inputs = tokenizer(
        text,
        return_tensors="pt",
        padding=True,
        truncation=True,
        max_length=128
    )

    inputs = {k:v.to(DEVICE) for k,v in inputs.items()}

    with torch.no_grad():

        emb = bert(**inputs).last_hidden_state[:,0,:]

    return emb

# =====================================================
# LIME EXPLAINER
# =====================================================

def lime_predict(texts):

    embeddings = []

    for t in texts:
        embeddings.append(get_embedding(t))

    embeddings = torch.cat(embeddings)

    with torch.no_grad():

        logits = model(embeddings)

        probs = torch.softmax(logits,dim=1)

    return probs.cpu().numpy()


lime_explainer = LimeTextExplainer(
    class_names=CLASS_NAMES,
    split_expression=" "
)

# =====================================================
# FLOW FEATURE EXTRACTOR
# =====================================================

class FlowFeatureExtractor:

    def __init__(self):
        self.reset()

    def reset(self):

        self.start_time=None
        self.last_time=None

        self.fwd_lens=[]
        self.bwd_lens=[]
        self.all_lens=[]

        self.syn=0
        self.fin=0
        self.rst=0
        self.psh=0
        self.ack=0
        self.urg=0

    def update(self,pkt):

        t=pkt["time"]
        l=pkt["len"]

        if self.start_time is None:
            self.start_time=t

        self.last_time=t

        self.all_lens.append(l)

        if pkt["dir"]=="fwd":
            self.fwd_lens.append(l)
        else:
            self.bwd_lens.append(l)

        flags=pkt["flags"]

        if flags & 0x02: self.syn+=1
        if flags & 0x01: self.fin+=1
        if flags & 0x04: self.rst+=1
        if flags & 0x08: self.psh+=1
        if flags & 0x10: self.ack+=1
        if flags & 0x20: self.urg+=1

    def compute(self):

        duration=max(self.last_time-self.start_time,1e-6)

        total_fwd=len(self.fwd_lens)
        total_bwd=len(self.bwd_lens)

        total_pkts=total_fwd+total_bwd
        total_bytes=sum(self.all_lens)

        pkt_mean=np.mean(self.all_lens)
        pkt_std=np.std(self.all_lens)

        flow_bytes_s=total_bytes/duration
        flow_pkts_s=total_pkts/duration

        features=[

            duration,
            total_fwd,
            total_bwd,
            total_bytes,

            flow_bytes_s,
            flow_pkts_s,

            pkt_mean,
            pkt_std,

            self.syn,
            self.fin,
            self.rst,
            self.psh,
            self.ack,
            self.urg
        ]

        while len(features)<NUM_FEATURES:
            features.append(0.0)

        return features[:NUM_FEATURES]

# =====================================================
# START TSHARK
# =====================================================

cmd=[

"tshark","-i",INTERFACE,
"-f","tcp",
"-T","fields",
"-E","separator=\t",

"-e","frame.time_epoch",
"-e","ip.src",
"-e","ip.dst",
"-e","tcp.srcport",
"-e","tcp.dstport",
"-e","ip.proto",
"-e","frame.len",
"-e","tcp.flags"
]

proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,text=True)

flows={}

print("\nReal-time IDS started\n")

# =====================================================
# MAIN LOOP
# =====================================================

for line in proc.stdout:

    fields=line.strip().split("\t")

    if len(fields)<8:
        continue

    ts,src,dst,sport,dport,proto,length,flags=fields

    if not src or not dst:
        continue

    try:

        pkt={
        "time":float(ts),
        "src":src,
        "dst":dst,
        "len":int(length),
        "flags":int(flags,16) if flags else 0
        }

    except:
        continue

    key=(src,dst,sport,dport,proto)

    if key not in flows:
        flows[key]=FlowFeatureExtractor()

    flow=flows[key]

    pkt["dir"]="fwd" if src==key[0] else "bwd"

    flow.update(pkt)

    duration=flow.last_time-flow.start_time if flow.start_time else 0

    if len(flow.all_lens)>=MIN_PKTS or duration>=WINDOW_TIME:

        features=flow.compute()

        features_scaled=scaler.transform(
            np.array(features).reshape(1,-1)
        )

        text=" ".join(
            [f"f{i}:{features_scaled[0][i]}" for i in range(NUM_FEATURES)]
        )

        emb=get_embedding(text)

        with torch.no_grad():

            logits=model(emb)

            probs=torch.softmax(logits,dim=1)

            pred=torch.argmax(probs,dim=1).item()

            confidence=float(probs[0][pred])

        label=CLASS_NAMES[pred]

        if label.lower()=="benign":

            print("BENIGN |",src,"→",dst)

        else:

            print("\n"+"="*60)

            print("ATTACK DETECTED")
            print("Type:",label)
            print("Confidence:",round(confidence,4))
            print("Flow:",src,"→",dst)

            explanation=lime_explainer.explain_instance(
                text,
                lime_predict,
                labels=[pred],
                num_features=5
            )

            print("\nTop Features:")

            for feature,weight in explanation.as_list(label=pred):

                arrow="↑" if weight>0 else "↓"

                print(feature,arrow,"(",round(weight,4),")")

            print("="*60)

        flows[key]=FlowFeatureExtractor()