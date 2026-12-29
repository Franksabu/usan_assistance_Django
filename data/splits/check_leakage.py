import sys
import pandas as pd

def main(train_p, val_p, test_p, key="flow_id"):
    tr = set(pd.read_csv(train_p)[key])
    va = set(pd.read_csv(val_p)[key])
    te = set(pd.read_csv(test_p)[key])
    print("Overlap train/val :", len(tr & va))
    print("Overlap train/test:", len(tr & te))
    print("Overlap val/test  :", len(va & te))

if __name__ == "__main__":
    main(*sys.argv[1:4])
