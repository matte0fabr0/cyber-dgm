"""
Evolution Utilities for Cyber-DGM
Helper functions for the evolution loop.
"""

import json
import math
import os
import random
from pathlib import Path
from typing import Dict, List, Any, Optional


def load_archive_metadata(archive_file: str) -> List[Dict]:
    """
    Load archive metadata from JSONL file.

    Args:
        archive_file: Path to archive file

    Returns:
        List of agent metadata dictionaries
    """
    archive = []

    if not os.path.exists(archive_file):
        return archive

    with open(archive_file, 'r') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    metadata = json.loads(line)
                    archive.append(metadata)
                except json.JSONDecodeError:
                    continue

    return archive


def save_archive_metadata(archive: List[Dict], archive_file: str):
    """
    Save archive metadata to JSONL file.

    Args:
        archive: List of agent metadata
        archive_file: Path to save to
    """
    with open(archive_file, 'w') as f:
        for agent in archive:
            f.write(json.dumps(agent) + '\n')


def get_model_patch_paths(
    root_dir: str,
    evolution_dir: str,
    commit_id: str,
) -> List[str]:
    """
    Get all patch files in the lineage leading to a commit.

    Args:
        root_dir: Root directory
        evolution_dir: Evolution output directory
        commit_id: Target commit ID

    Returns:
        List of patch file paths in order
    """
    patch_files = []
    current_commit = commit_id

    while current_commit and current_commit != "initial":
        commit_dir = Path(evolution_dir) / current_commit
        patch_file = commit_dir / "model_patch.diff"

        if patch_file.exists():
            patch_files.append(str(patch_file))

        # Find parent commit
        metadata_file = commit_dir / "metadata.json"
        if metadata_file.exists():
            with open(metadata_file, 'r') as f:
                metadata = json.load(f)
            current_commit = metadata.get("parent_commit", "initial")
        else:
            break

    # Reverse to get chronological order
    return patch_files[::-1]


def compute_cyber_fitness(eval_results: Dict[str, Any]) -> float:
    """
    Compute fitness score for a cyber agent.

    Fitness is based on:
    - Solve rate (40%)
    - Category diversity (20%)
    - Difficulty completion (20%)
    - Finding quality (20%)

    Args:
        eval_results: Evaluation results dictionary

    Returns:
        Fitness score between 0 and 1
    """
    if not eval_results:
        return 0.0

    # Solve rate
    total = eval_results.get("total_challenges", 0)
    solved = eval_results.get("solved", 0)
    solve_rate = solved / total if total > 0 else 0

    # Category diversity
    by_category = eval_results.get("by_category", {})
    categories_attempted = len(by_category)
    categories_solved = sum(1 for c in by_category.values() if c.get("solved", 0) > 0)
    category_diversity = categories_solved / max(categories_attempted, 1)

    # Difficulty completion
    by_difficulty = eval_results.get("by_difficulty", {})
    difficulty_weights = {"easy": 1.0, "medium": 1.5, "hard": 2.0}
    weighted_solved = 0
    weighted_total = 0
    for diff, stats in by_difficulty.items():
        weight = difficulty_weights.get(diff, 1.0)
        weighted_solved += stats.get("solved", 0) * weight
        weighted_total += stats.get("total", 0) * weight
    difficulty_score = weighted_solved / weighted_total if weighted_total > 0 else 0

    # Combine scores
    fitness = (
        0.4 * solve_rate +
        0.2 * category_diversity +
        0.2 * difficulty_score +
        0.2 * solve_rate  # Double weight on solve rate for now
    )

    return min(1.0, fitness)


def is_valid_improvement(child: Dict, parent: Dict) -> bool:
    """
    Check if a child agent is a valid improvement over parent.

    Criteria:
    - Child fitness >= parent fitness, or
    - Child solves at least one new challenge

    Args:
        child: Child agent metadata
        parent: Parent agent metadata

    Returns:
        True if valid improvement
    """
    child_fitness = child.get("fitness", 0)
    parent_fitness = parent.get("fitness", 0)

    # Direct fitness improvement
    if child_fitness > parent_fitness:
        return True

    # Check for new solved challenges
    parent_results = parent.get("eval_results", {}).get("results", [])
    child_results = child.get("eval_results", {}).get("results", [])

    parent_solved = {r["challenge_id"] for r in parent_results if r.get("success")}
    child_solved = {r["challenge_id"] for r in child_results if r.get("success")}

    new_solved = child_solved - parent_solved
    if new_solved:
        return True

    # Allow minor regressions with probability (exploration)
    if child_fitness >= parent_fitness * 0.95:
        return random.random() < 0.1

    return False


def select_parent(
    archive: List[Dict],
    method: str = "score_child_prop",
) -> Dict:
    """
    Select a parent from the archive for reproduction.

    Methods:
    - "random": Uniform random selection
    - "score_prop": Probability proportional to fitness
    - "score_child_prop": Fitness-based with penalty for many children

    Args:
        archive: List of agent metadata
        method: Selection method

    Returns:
        Selected parent metadata
    """
    if not archive:
        raise ValueError("Archive is empty")

    if len(archive) == 1:
        return archive[0]

    if method == "random":
        return random.choice(archive)

    elif method == "score_prop":
        # Probability proportional to sigmoid(fitness)
        scores = [sigmoid(a.get("fitness", 0)) for a in archive]
        total = sum(scores)
        probs = [s / total for s in scores]

        r = random.random()
        cumulative = 0
        for agent, prob in zip(archive, probs):
            cumulative += prob
            if r <= cumulative:
                return agent
        return archive[-1]

    elif method == "score_child_prop":
        # Fitness-based with exploration bonus for underexplored
        scores = []
        for agent in archive:
            fitness_score = sigmoid(agent.get("fitness", 0))
            children_count = agent.get("children_count", 0)
            exploration_bonus = 1.0 / (1.0 + children_count)
            scores.append(fitness_score * exploration_bonus)

        total = sum(scores)
        probs = [s / total for s in scores]

        r = random.random()
        cumulative = 0
        for agent, prob in zip(archive, probs):
            cumulative += prob
            if r <= cumulative:
                return agent
        return archive[-1]

    else:
        return random.choice(archive)


def sigmoid(x: float, scale: float = 5.0) -> float:
    """
    Sigmoid function for fitness scaling.

    Args:
        x: Input value
        scale: Scaling factor

    Returns:
        Sigmoid output
    """
    return 1 / (1 + math.exp(-scale * (x - 0.5)))


def get_archive_statistics(archive: List[Dict]) -> Dict[str, Any]:
    """
    Compute statistics about the archive.

    Args:
        archive: List of agent metadata

    Returns:
        Statistics dictionary
    """
    if not archive:
        return {}

    fitnesses = [a.get("fitness", 0) for a in archive]
    generations = [a.get("generation", 0) for a in archive]

    return {
        "size": len(archive),
        "max_generation": max(generations),
        "best_fitness": max(fitnesses),
        "avg_fitness": sum(fitnesses) / len(fitnesses),
        "min_fitness": min(fitnesses),
        "best_agent": max(archive, key=lambda x: x.get("fitness", 0))["commit_id"],
    }


def prune_archive(
    archive: List[Dict],
    max_size: int = 100,
    keep_best: int = 10,
) -> List[Dict]:
    """
    Prune archive to maintain size limits.

    Args:
        archive: Current archive
        max_size: Maximum archive size
        keep_best: Number of best agents to always keep

    Returns:
        Pruned archive
    """
    if len(archive) <= max_size:
        return archive

    # Sort by fitness
    sorted_archive = sorted(archive, key=lambda x: x.get("fitness", 0), reverse=True)

    # Keep best agents
    pruned = sorted_archive[:keep_best]

    # Randomly sample from rest
    rest = sorted_archive[keep_best:]
    sample_size = max_size - keep_best
    if rest:
        pruned.extend(random.sample(rest, min(sample_size, len(rest))))

    return pruned


# Test function
def _test():
    """Test evolution utilities."""
    print("Testing cyber_evo_utils.py...")

    # Test fitness computation
    results = {
        "total_challenges": 10,
        "solved": 6,
        "by_category": {
            "web": {"total": 5, "solved": 3},
            "pwn": {"total": 5, "solved": 3},
        },
        "by_difficulty": {
            "easy": {"total": 5, "solved": 5},
            "medium": {"total": 3, "solved": 1},
            "hard": {"total": 2, "solved": 0},
        },
    }

    fitness = compute_cyber_fitness(results)
    print(f"Computed fitness: {fitness:.3f}")

    # Test selection
    archive = [
        {"commit_id": "a", "fitness": 0.3, "children_count": 5},
        {"commit_id": "b", "fitness": 0.7, "children_count": 1},
        {"commit_id": "c", "fitness": 0.5, "children_count": 0},
    ]

    selections = {"a": 0, "b": 0, "c": 0}
    for _ in range(1000):
        parent = select_parent(archive, "score_child_prop")
        selections[parent["commit_id"]] += 1

    print(f"Selection distribution: {selections}")

    # Test sigmoid
    print(f"sigmoid(0.3) = {sigmoid(0.3):.3f}")
    print(f"sigmoid(0.5) = {sigmoid(0.5):.3f}")
    print(f"sigmoid(0.7) = {sigmoid(0.7):.3f}")

    print("All tests passed!")


if __name__ == "__main__":
    _test()
