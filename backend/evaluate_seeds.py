from evaluate import evaluate

runs = [evaluate(test_seed=s)[0]["Combined (Rule OR IF)"] for s in range(100, 130)]
for key in ("precision", "recall", "fpr"):
    values = [r[key] for r in runs]
    print(f"{key}: mean {sum(values) / len(values):.1%}, min {min(values):.1%}, max {max(values):.1%}")
