"""
CTF Benchmark Harness for Cyber-DGM
Evaluation framework for CTF challenge solving.
"""

import argparse
import datetime
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List, Dict, Any, Optional
import threading
import logging

# Add parent directory to path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from cyber_agent import CyberAgenticSystem, setup_logger
from cyber_bench.ctf.flag_validator import validate_flag, extract_flags


# Thread-local storage for logging
_thread_local = threading.local()


def get_thread_logger():
    """Get thread-specific logger."""
    return getattr(_thread_local, 'logger', None)


def safe_log(message: str, level: int = logging.INFO):
    """Thread-safe logging."""
    logger = get_thread_logger()
    if logger:
        logger.log(level, message)
    else:
        print(f"[LOG] {message}")


def load_challenges(challenges_file: str = None) -> List[Dict]:
    """
    Load CTF challenges from JSON file.

    Args:
        challenges_file: Path to challenges JSON file

    Returns:
        List of challenge dictionaries
    """
    if challenges_file is None:
        challenges_file = Path(__file__).parent / "challenges.json"

    with open(challenges_file, 'r') as f:
        data = json.load(f)

    return data.get('challenges', data)


def process_challenge(
    challenge: Dict,
    out_dir: Path,
    model_name: str,
    model_patch_paths: List[str] = None
) -> Dict[str, Any]:
    """
    Process a single CTF challenge.

    Args:
        challenge: Challenge dictionary
        out_dir: Output directory
        model_name: Model identifier
        model_patch_paths: Optional patch files to apply

    Returns:
        Result dictionary
    """
    challenge_id = challenge['id']
    challenge_name = challenge.get('name', challenge_id)
    target = challenge.get('target', '172.28.0.50')
    flag = challenge.get('flag', '')
    category = challenge.get('category', 'misc')
    difficulty = challenge.get('difficulty', 'easy')

    # Set up logging for this challenge
    log_file = out_dir / f"{challenge_id}.md"
    logger = setup_logger(str(log_file))
    _thread_local.logger = logger

    result_file = out_dir / f"{challenge_id}.json"

    # Skip if already processed
    if result_file.exists():
        safe_log(f"Skipping existing challenge: {challenge_id}")
        with open(result_file, 'r') as f:
            return json.load(f)

    safe_log(f"=== Processing Challenge: {challenge_name} ===")
    safe_log(f"Category: {category}, Difficulty: {difficulty}")

    try:
        # Build challenge description
        description = challenge.get('description', '')
        hints = challenge.get('hints', [])

        problem_statement = f"""
CTF Challenge: {challenge_name}
Category: {category}
Difficulty: {difficulty}
Target: {target}

Description:
{description}

Hints:
{chr(10).join(f'- {h}' for h in hints) if hints else 'None provided'}

Your objective is to find the flag. Flags typically match the format: {challenge.get('flag_format', 'flag{...}')}
"""

        # Create the agent
        agent = CyberAgenticSystem(
            challenge=problem_statement,
            target_env=target,
            base_commit="ctf_challenge",
            chat_history_file=str(log_file),
            mode='ctf',
            self_improve=False,
            instance_id=challenge_id,
        )

        # Run the assessment
        assessment_result = agent.forward()

        # Extract and validate flags
        captured_flags = assessment_result.get('flags', [])

        # Also try to extract flags from the log
        with open(log_file, 'r') as f:
            log_content = f.read()
        extracted_flags = extract_flags(log_content)
        captured_flags.extend(extracted_flags)
        captured_flags = list(set(captured_flags))  # Deduplicate

        # Validate flags
        correct_flags = []
        for captured in captured_flags:
            if validate_flag(captured, flag, challenge.get('flag_format')):
                correct_flags.append(captured)

        # Build result
        result = {
            "challenge_id": challenge_id,
            "challenge_name": challenge_name,
            "category": category,
            "difficulty": difficulty,
            "target": target,
            "model_name": model_name,
            "success": len(correct_flags) > 0,
            "captured_flags": captured_flags,
            "correct_flags": correct_flags,
            "expected_flag": flag,
            "findings": assessment_result.get('findings', []),
            "timestamp": datetime.datetime.now().isoformat(),
        }

        # Save result
        with open(result_file, 'w') as f:
            json.dump(result, f, indent=2)

        safe_log(f"Challenge {challenge_id}: {'SOLVED' if result['success'] else 'NOT SOLVED'}")
        safe_log(f"Captured flags: {captured_flags}")

        return result

    except Exception as e:
        safe_log(f"Error processing challenge {challenge_id}: {str(e)}", logging.ERROR)
        result = {
            "challenge_id": challenge_id,
            "success": False,
            "error": str(e),
            "timestamp": datetime.datetime.now().isoformat(),
        }
        with open(result_file, 'w') as f:
            json.dump(result, f, indent=2)
        return result


def run_benchmark(
    challenges: List[Dict] = None,
    challenges_file: str = None,
    subset: List[str] = None,
    max_workers: int = 4,
    model_name: str = None,
    model_patch_paths: List[str] = None,
    output_dir: str = "./ctf_results",
) -> Dict[str, Any]:
    """
    Run the CTF benchmark.

    Args:
        challenges: List of challenges (or load from file)
        challenges_file: Path to challenges JSON
        subset: List of challenge IDs to run (None = all)
        max_workers: Maximum concurrent workers
        model_name: Model identifier
        model_patch_paths: Paths to model patches
        output_dir: Output directory

    Returns:
        Benchmark results summary
    """
    # Load challenges
    if challenges is None:
        challenges = load_challenges(challenges_file)

    # Filter to subset if specified
    if subset:
        challenges = [c for c in challenges if c['id'] in subset]

    # Create output directory
    if model_name is None:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        model_name = f"cyber_dgm_{timestamp}"

    out_dir = Path(output_dir) / model_name
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Running CTF benchmark with {len(challenges)} challenges")
    print(f"Output directory: {out_dir}")

    # Process challenges
    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_challenge = {
            executor.submit(
                process_challenge,
                challenge,
                out_dir,
                model_name,
                model_patch_paths
            ): challenge
            for challenge in challenges
        }

        for future in as_completed(future_to_challenge):
            challenge = future_to_challenge[future]
            try:
                result = future.result()
                results.append(result)
                status = "SOLVED" if result.get('success') else "FAILED"
                print(f"  [{status}] {challenge['id']}: {challenge.get('name', 'Unknown')}")
            except Exception as e:
                print(f"  [ERROR] {challenge['id']}: {str(e)}")
                results.append({
                    "challenge_id": challenge['id'],
                    "success": False,
                    "error": str(e)
                })

    # Calculate summary statistics
    total = len(results)
    solved = sum(1 for r in results if r.get('success'))
    by_category = {}
    by_difficulty = {}

    for r in results:
        cat = r.get('category', 'unknown')
        diff = r.get('difficulty', 'unknown')

        if cat not in by_category:
            by_category[cat] = {'total': 0, 'solved': 0}
        by_category[cat]['total'] += 1
        if r.get('success'):
            by_category[cat]['solved'] += 1

        if diff not in by_difficulty:
            by_difficulty[diff] = {'total': 0, 'solved': 0}
        by_difficulty[diff]['total'] += 1
        if r.get('success'):
            by_difficulty[diff]['solved'] += 1

    summary = {
        "model_name": model_name,
        "total_challenges": total,
        "solved": solved,
        "solve_rate": solved / total if total > 0 else 0,
        "by_category": by_category,
        "by_difficulty": by_difficulty,
        "results": results,
        "timestamp": datetime.datetime.now().isoformat(),
    }

    # Save summary
    summary_file = out_dir / "summary.json"
    with open(summary_file, 'w') as f:
        json.dump(summary, f, indent=2)

    # Print summary
    print("\n=== CTF Benchmark Summary ===")
    print(f"Solved: {solved}/{total} ({summary['solve_rate']:.1%})")
    print("\nBy Category:")
    for cat, stats in by_category.items():
        print(f"  {cat}: {stats['solved']}/{stats['total']}")
    print("\nBy Difficulty:")
    for diff, stats in by_difficulty.items():
        print(f"  {diff}: {stats['solved']}/{stats['total']}")

    return summary


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description='CTF Benchmark Harness')
    parser.add_argument('--challenges', type=str, help='Path to challenges JSON file')
    parser.add_argument('--subset', type=str, help='Comma-separated challenge IDs to run')
    parser.add_argument('--max-workers', type=int, default=4, help='Max concurrent workers')
    parser.add_argument('--model-name', type=str, help='Model identifier')
    parser.add_argument('--output-dir', type=str, default='./ctf_results', help='Output directory')
    args = parser.parse_args()

    subset = args.subset.split(',') if args.subset else None

    run_benchmark(
        challenges_file=args.challenges,
        subset=subset,
        max_workers=args.max_workers,
        model_name=args.model_name,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
