"""Evaluate the detector against a labelled CSV dataset.

Usage:
    python evaluate.py                                   # uses data/evaluation_set.csv
    python evaluate.py data/my_dataset.csv --threshold High
    python evaluate.py --out results/predictions.csv

CSV format: two columns with a header row: text,label
label must be "phishing" or "legitimate".

A message is predicted as phishing when its risk level is at or above
--threshold (default: Medium).
"""
import argparse
import csv
import os
import sys

from detector import analyse_message

LEVELS = {'Low': 0, 'Medium': 1, 'High': 2}


def load(path):
    with open(path, newline='', encoding='utf-8') as f:
        rows = [r for r in csv.DictReader(f) if r.get('text', '').strip()]
    bad = [r['label'] for r in rows if r.get('label', '').strip().lower() not in ('phishing', 'legitimate')]
    if bad:
        sys.exit(f'Labels must be "phishing" or "legitimate". Found: {sorted(set(bad))}')
    return rows


def evaluate(rows, threshold):
    tp = fp = tn = fn = 0
    predictions = []
    for r in rows:
        result = analyse_message(r['text'])
        predicted = 'phishing' if LEVELS[result['risk']] >= LEVELS[threshold] else 'legitimate'
        actual = r['label'].strip().lower()
        if predicted == 'phishing' and actual == 'phishing':
            tp += 1
        elif predicted == 'phishing':
            fp += 1
        elif actual == 'phishing':
            fn += 1
        else:
            tn += 1
        predictions.append({'text': r['text'], 'label': actual, 'predicted': predicted,
                             'risk': result['risk'], 'score': result['score'],
                             'indicators': '; '.join(i['label'] for i in result['indicators'])})

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    metrics = dict(total=total, tp=tp, fp=fp, tn=tn, fn=fn,
                   accuracy=accuracy, precision=precision, recall=recall, f1=f1)
    return metrics, predictions


def main():
    parser = argparse.ArgumentParser(description='Evaluate CyberSafe Nepal detector.')
    parser.add_argument('dataset', nargs='?', default='data/evaluation_set.csv')
    parser.add_argument('--threshold', choices=['Medium', 'High'], default='Medium')
    parser.add_argument('--out', help='optional CSV file to save every prediction')
    args = parser.parse_args()

    rows = load(args.dataset)
    m, predictions = evaluate(rows, args.threshold)

    print(f'\nDataset: {args.dataset}  ({m["total"]} messages)   Threshold: {args.threshold}')
    print('\nConfusion matrix')
    print('                     Predicted phishing   Predicted legitimate')
    print(f'Actual phishing      {m["tp"]:>18}   {m["fn"]:>20}')
    print(f'Actual legitimate    {m["fp"]:>18}   {m["tn"]:>20}')
    print(f'\nAccuracy : {m["accuracy"]:.2%}')
    print(f'Precision: {m["precision"]:.2%}   (of messages flagged, how many were really phishing)')
    print(f'Recall   : {m["recall"]:.2%}   (of real phishing, how many were caught)')
    print(f'F1-score : {m["f1"]:.2%}')

    errors = [p for p in predictions if p['predicted'] != p['label']]
    if errors:
        print(f'\nMisclassified ({len(errors)}):')
        for p in errors:
            kind = 'False positive' if p['predicted'] == 'phishing' else 'False negative'
            print(f'  [{kind}] score={p["score"]} risk={p["risk"]}: {p["text"][:90]}')

    if args.out:
        os.makedirs(os.path.dirname(args.out) or '.', exist_ok=True)
        with open(args.out, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=list(predictions[0].keys()))
            w.writeheader()
            w.writerows(predictions)
        print(f'\nSaved predictions to {args.out}')


if __name__ == '__main__':
    main()
