#!/usr/bin/env python3
"""Poisson football model.

Usage: python3 main.py results.csv "Home Team" "Away Team"
CSV columns: home,away,home_goals,away_goals
Without arguments it runs on a small made-up example.
"""
import csv
import math
import sys

EXAMPLE = [("A", "B", 2, 1), ("B", "C", 0, 0), ("C", "A", 1, 3),
           ("B", "A", 1, 1), ("C", "B", 2, 0), ("A", "C", 2, 2)]


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return [(r["home"], r["away"], int(r["home_goals"]), int(r["away_goals"]))
                for r in csv.DictReader(f)]


def expected_goals(matches, home, away):
    teams = {m[0] for m in matches} | {m[1] for m in matches}
    for t in (home, away):
        if t not in teams:
            raise SystemExit(f"Unknown team: {t}. Teams: {', '.join(sorted(teams))}")
    avg_h = sum(m[2] for m in matches) / len(matches)
    avg_a = sum(m[3] for m in matches) / len(matches)

    def strength(values, league_avg):
        # 5 average games are added so that few matches do not give extreme ratings
        return (sum(values) + 5 * league_avg) / ((len(values) + 5) * league_avg) if league_avg else 1.0

    home_att = strength([m[2] for m in matches if m[0] == home], avg_h)
    home_def = strength([m[3] for m in matches if m[0] == home], avg_a)
    away_att = strength([m[3] for m in matches if m[1] == away], avg_a)
    away_def = strength([m[2] for m in matches if m[1] == away], avg_h)
    return avg_h * home_att * away_def, avg_a * away_att * home_def


def poisson(k, mean):
    return math.exp(-mean) * mean ** k / math.factorial(k)


def predict(matches, home, away):
    xh, xa = expected_goals(matches, home, away)
    grid = {(h, a): poisson(h, xh) * poisson(a, xa) for h in range(11) for a in range(11)}
    total = sum(grid.values())
    win = sum(p for (h, a), p in grid.items() if h > a) / total
    draw = sum(p for (h, a), p in grid.items() if h == a) / total
    best = max(grid, key=grid.get)
    return xh, xa, win, draw, 1 - win - draw, best


if __name__ == "__main__":
    if len(sys.argv) == 4:
        data, home, away = load(sys.argv[1]), sys.argv[2], sys.argv[3]
    else:
        print("Example data (made up):")
        data, home, away = EXAMPLE, "A", "B"
    if not data:
        raise SystemExit("The CSV has no matches")
    xh, xa, w, d, l, best = predict(data, home, away)
    print(f"{home} vs {away}")
    print(f"Expected goals: {xh:.2f} - {xa:.2f}")
    print(f"Home win {w:.0%} | Draw {d:.0%} | Away win {l:.0%}")
    print(f"Most likely score: {best[0]}-{best[1]}")
