import argparse
import json
import math
import random
from pathlib import Path

from .features import nn_input_gen


NUM_HIDDEN = 16
NUM_OUTPUTS = 5
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "data" / "neuris_dataset.json"
MODEL_DIR = PROJECT_ROOT / "model_parameters"

LABEL_MAP = {
    "SAFE": 0,
    "XSS": 1,
    "SQLI": 2,
    "PATH_TRAVERSAL": 3,
    "COMMAND_INJECTION": 4,
}
INT_TO_LABEL = {index: label for label, index in LABEL_MAP.items()}


def sigmoid(x):
    if x >= 0:
        z = math.exp(-x)
        return 1 / (1 + z)

    z = math.exp(x)
    return z / (1 + z)


def load_json(path):
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def normalize_neuron(neuron, expected_weights, path):
    if "weights" in neuron:
        weights = neuron["weights"]
    else:
        weights = [neuron[f"w{i + 1}"] for i in range(expected_weights)]
        neuron = {"weights": weights, "bias": neuron["bias"]}

    if len(weights) != expected_weights:
        raise ValueError(
            f"{path} has {len(weights)} weights, expected {expected_weights}"
        )

    if "bias" not in neuron:
        raise ValueError(f"{path} is missing bias")

    return neuron


def load_model():
    hidden_weights = []
    output_weights = []

    for i in range(NUM_HIDDEN):
        path = MODEL_DIR / f"hidden_N_{i + 1}.json"
        hidden_weights.append(normalize_neuron(load_json(path), 11, path))

    for i in range(NUM_OUTPUTS):
        path = MODEL_DIR / f"output_N_{i + 1}.json"
        output_weights.append(normalize_neuron(load_json(path), NUM_HIDDEN, path))

    return hidden_weights, output_weights


def save_model(hidden_weights, output_weights):
    for i, neuron in enumerate(hidden_weights, start=1):
        save_json(MODEL_DIR / f"hidden_N_{i}.json", neuron)

    for i, neuron in enumerate(output_weights, start=1):
        save_json(MODEL_DIR / f"output_N_{i}.json", neuron)


def forward(inputs, neuron):
    weights = neuron["weights"]
    score = sum(inputs[i] * weights[i] for i in range(len(inputs))) + neuron["bias"]
    return sigmoid(score)


def predict_scores(text, hidden_weights=None, output_weights=None):
    if hidden_weights is None or output_weights is None:
        hidden_weights, output_weights = load_model()

    features = nn_input_gen(text)
    hidden_outputs = [
        forward(features, hidden_weights[i])
        for i in range(NUM_HIDDEN)
    ]
    return [
        forward(hidden_outputs, output_weights[i])
        for i in range(NUM_OUTPUTS)
    ]


def predict(text, hidden_weights=None, output_weights=None):
    scores = predict_scores(text, hidden_weights, output_weights)
    best_index = max(range(len(scores)), key=lambda i: scores[i])
    label = INT_TO_LABEL[best_index]
    return {
        "prediction": label,
        "confidence": scores[best_index],
        "scores": {
            output_label: scores[index]
            for output_label, index in LABEL_MAP.items()
        },
        "features": nn_input_gen(text),
    }


def make_target(label):
    if label not in LABEL_MAP:
        raise ValueError(f"Unrecognized label: {label!r}")

    target = [0] * NUM_OUTPUTS
    target[LABEL_MAP[label]] = 1
    return target


def train_item(item, hidden_weights, output_weights, lr):
    nn_input = nn_input_gen(item["input"])

    hidden_outputs = [forward(nn_input, hidden_weights[i]) for i in range(NUM_HIDDEN)]
    predictions = [forward(hidden_outputs, output_weights[i]) for i in range(NUM_OUTPUTS)]
    target = make_target(item["label"])

    errors = [target[i] - predictions[i] for i in range(NUM_OUTPUTS)]
    gradients = [
        errors[i] * predictions[i] * (1 - predictions[i])
        for i in range(NUM_OUTPUTS)
    ]

    hidden_errors = [
        sum(output_weights[o]["weights"][h] * gradients[o] for o in range(NUM_OUTPUTS))
        for h in range(NUM_HIDDEN)
    ]
    hidden_gradients = [
        hidden_errors[h] * hidden_outputs[h] * (1 - hidden_outputs[h])
        for h in range(NUM_HIDDEN)
    ]

    for o in range(NUM_OUTPUTS):
        for h in range(NUM_HIDDEN):
            output_weights[o]["weights"][h] += gradients[o] * hidden_outputs[h] * lr
        output_weights[o]["bias"] += gradients[o] * lr

    for h in range(NUM_HIDDEN):
        for i in range(len(nn_input)):
            hidden_weights[h]["weights"][i] += hidden_gradients[h] * nn_input[i] * lr
        hidden_weights[h]["bias"] += hidden_gradients[h] * lr

    return predictions, errors


def load_dataset(limit=None):
    data = load_json(DATASET_PATH)

    unknown_labels = sorted({item["label"] for item in data} - set(LABEL_MAP))
    if unknown_labels:
        raise ValueError(f"Dataset contains unknown labels: {unknown_labels}")

    if limit is not None:
        data = data[:limit]

    return data


def train(epochs, limit=None, lr=0.1, save=True, verbose=True):
    hidden_weights, output_weights = load_model()
    data = load_dataset(limit)

    for epoch in range(epochs):
        random.shuffle(data)
        correct_this_epoch = 0
        for item in data:
            predictions, errors = train_item(item, hidden_weights, output_weights, lr)
            if verbose:
                print(
                    f"Epoch: {epoch}, Input: {item['input']}, "
                    f"Label: {item['label']}, Predictions: {predictions}, "
                    f"Errors: {errors}"
                )

    if save:
        save_model(hidden_weights, output_weights)
        print("Training complete. Weights saved.")
    else:
        print("Training complete. Weights not saved.")


def parse_args():
    parser = argparse.ArgumentParser(description="Train the Neuris classifier.")
    parser.add_argument("--epochs", type=int, default=1000)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--lr", type=float, default=0.1)
    parser.add_argument("--no-save", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    train(
        epochs=args.epochs,
        limit=args.limit,
        lr=args.lr,
        save=not args.no_save,
        verbose=not args.quiet,
    )


if __name__ == "__main__":
    main()
