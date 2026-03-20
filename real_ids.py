import subprocess
import numpy as np
import torch
import torch.nn as nn
import joblib
import time
from transformers import DistilBertModel, DistilBertTokenizer
from lime.lime_text import LimeTextExplainer

# =====================================================
# CONFIGURATION
# =====================================================

INTERFACE = "4"

MIN_PKTS = 15
WINDOW_TIME = 3

CONF_THRESHOLD = 0.97

CLASS_NAMES = {
0:"BENIGN",1:"Bot",2:"DDoS",3:"DoS GoldenEye",
4:"DoS Hulk",5:"DoS Slowhttptest",6:"DoS slowloris",
7:"FTP-Patator",8:"Heartbleed",9:"Infiltration",
10:"PortScan",11:"SSH-Patator",12:"Web Attack - Brute Force",
13:"Web Attack - SQL Injection",14:"Web Attack - XSS"
}

NUM_CLASSES = 15

# memory for prediction smoothing
prediction_memory = {}

# =====================================================
# LOAD MODELS
# =====================================================

print("[INFO] Loading models...")

scaler = joblib.load("scaler.pkl")

tokenizer = DistilBertTokenizer.from_pretrained("distilbert-base-uncased")
bert = DistilBertModel.from_pretrained("distilbert-base-uncased")
bert.eval()

class MLP(nn.Module):

    def __init__(self,input_dim=768,num_classes=NUM_CLASSES):
        super().__init__()

        self.net = nn.Sequential(

            nn.Linear(input_dim,512),
            nn.BatchNorm1d(512),
            nn.ReLU(),
            nn.Dropout(0.3),

            nn.Linear(512,256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Dropout(0.3),

            nn.Linear(256,num_classes)
        )

    def forward(self,x):
        return self.net(x)

mlp = MLP()
mlp.load_state_dict(torch.load("mlp_best.pt",map_location="cpu"))
mlp.eval()

print("[INFO] Models loaded successfully.")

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
        self.all_times=[]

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

        self.all_times.append(t)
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

        pkt_mean=np.mean(self.all_lens) if self.all_lens else 0
        pkt_std=np.std(self.all_lens) if self.all_lens else 0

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

        while len(features)<78:
            features.append(0.0)

        return features

# =====================================================
# PREDICTION
# =====================================================

def predict_proba(texts):

    with torch.no_grad():

        inputs=tokenizer(
            texts,
            return_tensors="pt",
            padding=True,
            truncation=True,
            max_length=512
        )

        emb=bert(**inputs).last_hidden_state[:,0,:]

        logits=mlp(emb)

        probs=torch.softmax(logits,dim=1)

    return probs.numpy()

# =====================================================
# LIME EXPLAINER
# =====================================================

lime_explainer=LimeTextExplainer(
class_names=[CLASS_NAMES[i] for i in range(NUM_CLASSES)],
split_expression=" "
)

# =====================================================
# START TSHARK
# =====================================================

cmd=[

"tshark","-i",INTERFACE,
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

proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)

flows={}

print("\n[INFO] Real-time IDS started...\n")

# =====================================================
# MAIN LOOP
# =====================================================

last_cleanup=time.time()

for line in proc.stdout:

    fields=line.strip().split("\t")

    if len(fields)<8:
        continue

    ts,src,dst,sport,dport,proto,length,flags=fields

    if not src or not dst:
        continue

    # ignore internal traffic
    if src.startswith("192.168") and dst.startswith("192.168"):
        continue

    # ignore HTTPS flows
    if dport=="443":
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

        if sum(flow.all_lens)<800:
            flows[key]=FlowFeatureExtractor()
            continue

        features=flow.compute()

        features_scaled=scaler.transform(np.array(features).reshape(1,-1))

        text=" ".join([f"f{i}:{v:.6f}" for i,v in enumerate(features_scaled[0])])

        probs=predict_proba([text])

        pred=int(np.argmax(probs))
        confidence=float(probs[0][pred])

        flow_id=f"{src}->{dst}:{dport}"

        if flow_id not in prediction_memory:
            prediction_memory[flow_id]=[]

        prediction_memory[flow_id].append(pred)
        prediction_memory[flow_id]=prediction_memory[flow_id][-5:]

        attack_votes=prediction_memory[flow_id].count(pred)

        if pred!=0 and confidence>CONF_THRESHOLD and attack_votes>=3:

            print("\n"+"="*50)
            print("⚠ ATTACK DETECTED")
            print("Type :",CLASS_NAMES[pred])
            print("Confidence :",round(confidence,4))
            print("Flow :",src,"→",dst,":",dport)

            try:

                explanation=lime_explainer.explain_instance(
                text,
                predict_proba,
                labels=[pred],
                num_features=5,
                num_samples=100
                )

                print("\nTop Contributing Features:")

                for feature,weight in explanation.as_list(label=pred):

                    arrow="↑" if weight>0 else "↓"

                    print(feature,arrow,"(",round(weight,4),")")

            except Exception as e:
                print("[LIME Error]",e)

            print("="*50)

        elif confidence>0.85:

            print("✅ BENIGN |",src,"→",dst,":",dport,"| Conf:",round(confidence,4))

        flows[key]=FlowFeatureExtractor()

    now=time.time()

    if now-last_cleanup>10:

        stale=[k for k,v in flows.items() if v.last_time and (now-v.last_time)>5]

        for k in stale:
            del flows[k]

        last_cleanup=now