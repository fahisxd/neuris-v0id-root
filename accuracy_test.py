import argparse
from collections import Counter, defaultdict

from feature_extraction import nn_input_gen
from Training import LABEL_MAP, NUM_HIDDEN, NUM_OUTPUTS, forward, load_dataset, load_model


INT_TO_LABEL = {index: label for label, index in LABEL_MAP.items()}


def predict_scores(text, hidden_weights, output_weights):
    nn_input = nn_input_gen(text)
    hidden_outputs = [forward(nn_input, hidden_weights[i]) for i in range(NUM_HIDDEN)]
    return [forward(hidden_outputs, output_weights[i]) for i in range(NUM_OUTPUTS)]


def predict_label(text, hidden_weights, output_weights):
    scores = predict_scores(text, hidden_weights, output_weights)
    best_index = max(range(len(scores)), key=lambda i: scores[i])
    return INT_TO_LABEL[best_index], scores


def percent(value):
    return f"{value * 100:.2f}%"


def evaluate(limit=None, show_mistakes=10):
    hidden_weights, output_weights = load_model()
    data = load_dataset(limit=limit)

    correct = 0
    total = len(data)
    label_totals = Counter()
    label_correct = Counter()
    confusion = defaultdict(Counter)
    mistakes = []

    for item in data:
        actual = item["label"]
        predicted, scores = predict_label(item["input"], hidden_weights, output_weights)

        label_totals[actual] += 1
        confusion[actual][predicted] += 1

        if predicted == actual:
            correct += 1
            label_correct[actual] += 1
        elif len(mistakes) < show_mistakes:
            mistakes.append(
                {
                    "input": item["input"],
                    "actual": actual,
                    "predicted": predicted,
                    "confidence": max(scores),
                }
            )

    accuracy = correct / total if total else 0.0
    print(f"Total samples: {total}")
    print(f"Correct: {correct}")
    print(f"Accuracy: {percent(accuracy)}")

    print("\nPer-label accuracy:")
    for label in LABEL_MAP:
        label_total = label_totals[label]
        label_hits = label_correct[label]
        label_accuracy = label_hits / label_total if label_total else 0.0
        print(f"  {label}: {label_hits}/{label_total} ({percent(label_accuracy)})")

    print("\nConfusion matrix:")
    header = ["actual \\ predicted", *LABEL_MAP.keys()]
    widths = [max(len(label), 7) for label in header]
    row_format = "  " + "  ".join(f"{{:<{width}}}" for width in widths)
    print(row_format.format(*header))
    for actual in LABEL_MAP:
        row = [actual]
        row.extend(str(confusion[actual][predicted]) for predicted in LABEL_MAP)
        print(row_format.format(*row))

    if mistakes:
        print(f"\nFirst {len(mistakes)} mistakes:")
        for i, mistake in enumerate(mistakes, start=1):
            print(
                f"  {i}. actual={mistake['actual']} "
                f"predicted={mistake['predicted']} "
                f"confidence={mistake['confidence']:.4f}"
            )
            print(f"     input={mistake['input']}")


def predict_one(text):
    hidden_weights, output_weights = load_model()
    label, scores = predict_label(text, hidden_weights, output_weights)
    print(f"Prediction: {label}")
    for output_label in LABEL_MAP:
        score = scores[LABEL_MAP[output_label]]
        print(f"  {output_label}: {score:.4f}")


def parse_args():
    parser = argparse.ArgumentParser(description="Test Neuris model accuracy.")
    parser.add_argument("--limit", type=int, default=None, help="Evaluate only the first N rows.")
    parser.add_argument(
        "--show-mistakes",
        type=int,
        default=10,
        help="Number of incorrect predictions to print.",
    )
    parser.add_argument("--input", default=None, help="Classify one custom input string.")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.input is not None:
        predict_one(args.input)
        return

    evaluate(limit=args.limit, show_mistakes=args.show_mistakes)


if __name__ == "__main__":
    main()
