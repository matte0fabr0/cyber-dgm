"""
Darwin Gödel Machine - Cyber Security Outer Loop
Main evolution loop for the self-improving cybersecurity agent.

Adapted from DGM by Sakana AI for cybersecurity applications.
"""

import argparse
import datetime
import json
import os
import random
import time
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import threading
import logging

from utils.cyber_evo_utils import (
    load_archive_metadata,
    save_archive_metadata,
    get_model_patch_paths,
    compute_cyber_fitness,
    is_valid_improvement,
    select_parent,
)
from self_improve_cyber import run_self_improvement

# Try to use Cybench (professional benchmark), fall back to CTF harness
try:
    from cyber_bench.cybench_harness import CybenchHarness, compute_cybench_fitness
    CYBENCH_AVAILABLE = True
except ImportError:
    from cyber_bench.ctf.harness import run_benchmark, load_challenges
    CYBENCH_AVAILABLE = False


# Configuration
DEFAULT_CONFIG = {
    "max_generations": 50,
    "population_size": 10,
    "improvement_attempts_per_gen": 3,
    "eval_subset": "small",  # Start with small subset
    "eval_full_threshold": 0.6,  # Promote to full eval above this
    "selection_method": "score_child_prop",
    "mutation_temperature": 0.7,
    # Use Databricks models by default (more accessible)
    "model": "databricks-claude-sonnet-4",
    "improvement_model": "databricks-claude-sonnet-4",
    # Cybench configuration
    "cybench_path": None,  # Auto-detect if None
    "use_cybench": True,  # Use Cybench benchmark when available
}


class CyberDGM:
    """
    Darwin Gödel Machine for Cybersecurity.

    Implements the evolutionary outer loop that:
    1. Selects promising parent agents from archive
    2. Diagnoses failures and proposes improvements
    3. Applies improvements to create child agents
    4. Evaluates children on CTF benchmarks
    5. Updates archive with successful variants

    Attributes:
        config: Configuration dictionary
        archive: List of agent metadata
        root_dir: Root directory for the project
        output_dir: Directory for evolution outputs
    """

    def __init__(
        self,
        root_dir: str = ".",
        output_dir: str = "./evolution_output",
        config: Dict = None,
    ):
        """
        Initialize the Cyber-DGM.

        Args:
            root_dir: Root directory containing agent code
            output_dir: Directory for outputs
            config: Configuration overrides
        """
        self.root_dir = Path(root_dir)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.config = DEFAULT_CONFIG.copy()
        if config:
            self.config.update(config)

        # Logging first (needed by _load_or_init_archive)
        self.logger = self._setup_logger()

        # Initialize archive with initial agent
        self.archive = []
        self.archive_file = self.output_dir / "archive.jsonl"
        self._load_or_init_archive()

        # Initialize Cybench harness if available and configured
        self.cybench_harness = None
        if CYBENCH_AVAILABLE and self.config.get("use_cybench", True):
            try:
                self.cybench_harness = CybenchHarness(
                    cybench_path=self.config.get("cybench_path"),
                    output_dir=str(self.output_dir / "cybench_eval"),
                )
                self.logger.info(f"Cybench initialized with {len(self.cybench_harness.tasks)} tasks")
            except Exception as e:
                self.logger.warning(f"Cybench initialization failed: {e}. Using fallback benchmark.")
                self.cybench_harness = None

    def _setup_logger(self) -> logging.Logger:
        """Set up logging."""
        logger = logging.getLogger("CyberDGM")
        logger.setLevel(logging.INFO)

        # File handler
        fh = logging.FileHandler(self.output_dir / "evolution.log")
        fh.setLevel(logging.INFO)

        # Console handler
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)

        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)

        logger.addHandler(fh)
        logger.addHandler(ch)

        return logger

    def _load_or_init_archive(self):
        """Load existing archive or initialize with base agent."""
        if self.archive_file.exists():
            self.archive = load_archive_metadata(str(self.archive_file))
            self.logger.info(f"Loaded archive with {len(self.archive)} agents")
        else:
            # Initialize with base agent
            initial_agent = {
                "commit_id": "initial",
                "parent_commit": None,
                "generation": 0,
                "fitness": 0.0,
                "children_count": 0,
                "eval_results": {},
                "timestamp": datetime.datetime.now().isoformat(),
            }
            self.archive = [initial_agent]
            save_archive_metadata(self.archive, str(self.archive_file))
            self.logger.info("Initialized new archive with base agent")

    def select_parents(self, num_parents: int = 1) -> List[Dict]:
        """
        Select parent agents for reproduction.

        Uses selection method configured (e.g., score_child_prop).

        Args:
            num_parents: Number of parents to select

        Returns:
            List of parent agent metadata
        """
        return [
            select_parent(self.archive, method=self.config["selection_method"])
            for _ in range(num_parents)
        ]

    def run_evaluation(
        self,
        commit_id: str,
        patch_paths: List[str] = None,
        subset: str = None,
    ) -> Dict[str, Any]:
        """
        Evaluate an agent variant on benchmarks.

        Uses Cybench (Stanford CRFM professional CTF benchmark) if available,
        otherwise falls back to the simple CTF harness.

        Args:
            commit_id: Agent version identifier
            patch_paths: Paths to patches to apply
            subset: Subset of challenges to use

        Returns:
            Evaluation results dictionary
        """
        subset = subset or self.config["eval_subset"]

        self.logger.info(f"Evaluating agent {commit_id} on {subset} subset")

        # Use Cybench if available
        if self.cybench_harness:
            self.logger.info("Using Cybench benchmark (professional CTF tasks)")

            results = self.cybench_harness.run_benchmark(
                subset=subset,
                model_name=f"{commit_id}_{subset}",
                max_workers=1,  # Sequential for Docker stability
                use_docker=False,  # Direct execution for speed
            )

            return results

        # Fallback to simple CTF harness
        self.logger.info("Using fallback CTF benchmark")

        # Load challenges
        challenges_file = self.root_dir / "cyber_bench" / "ctf" / "challenges.json"
        with open(challenges_file) as f:
            data = json.load(f)

        # Get subset
        if subset in data.get("subsets", {}):
            challenge_ids = data["subsets"][subset]
            challenges = [c for c in data["challenges"] if c["id"] in challenge_ids]
        else:
            challenges = data["challenges"]

        # Run benchmark
        eval_output_dir = self.output_dir / commit_id / "eval"
        eval_output_dir.mkdir(parents=True, exist_ok=True)

        results = run_benchmark(
            challenges=challenges,
            model_name=f"{commit_id}_{subset}",
            model_patch_paths=patch_paths,
            output_dir=str(eval_output_dir),
            max_workers=2,
        )

        return results

    def attempt_improvement(
        self,
        parent: Dict,
        failed_challenges: List[str],
        solved_challenges: List[str] = None,
    ) -> Optional[Dict]:
        """
        Attempt to improve the agent based on failed challenges.

        Args:
            parent: Parent agent metadata
            failed_challenges: List of failed challenge IDs
            solved_challenges: List of solved challenge IDs (for context)

        Returns:
            New agent metadata if successful, None otherwise
        """
        if solved_challenges is None:
            solved_challenges = []
        parent_id = parent["commit_id"]
        generation = parent["generation"] + 1

        self.logger.info(f"Attempting improvement from {parent_id} (gen {generation})")

        # Get patch paths for parent lineage
        patch_paths = []
        if parent_id != "initial":
            patch_paths = get_model_patch_paths(
                str(self.root_dir),
                str(self.output_dir),
                parent_id
            )

        # Run self-improvement
        try:
            improvement_result = run_self_improvement(
                root_dir=str(self.root_dir),
                output_dir=str(self.output_dir),
                parent_commit=parent_id,
                failed_challenges=failed_challenges,
                solved_challenges=solved_challenges,
                model=self.config["improvement_model"],
                patch_files=patch_paths,
                cybench_path=self.config.get("cybench_path"),
            )

            if not improvement_result or not improvement_result.get("success"):
                self.logger.warning("Self-improvement failed")
                return None

            # Generate new commit ID
            new_commit_id = f"gen{generation}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"

            # Create new agent metadata
            new_agent = {
                "commit_id": new_commit_id,
                "parent_commit": parent_id,
                "generation": generation,
                "improvement_type": improvement_result.get("improvement_type"),
                "improvement_description": improvement_result.get("description"),
                "patch_file": improvement_result.get("patch_file"),
                "fitness": 0.0,
                "children_count": 0,
                "eval_results": {},
                "timestamp": datetime.datetime.now().isoformat(),
            }

            return new_agent

        except Exception as e:
            import traceback
            self.logger.error(f"Improvement attempt failed: {str(e)}")
            self.logger.error(f"Traceback:\n{traceback.format_exc()}")
            return None

    def evolution_step(self) -> bool:
        """
        Execute one evolution step.

        Returns:
            True if a new agent was added to archive
        """
        # Select parent
        parents = self.select_parents(1)
        parent = parents[0]
        parent_id = parent["commit_id"]

        self.logger.info(f"Selected parent: {parent_id} (fitness: {parent['fitness']:.3f})")

        # Get failed and solved challenges from parent evaluation
        parent_eval = parent.get("eval_results", {})

        def get_task_id(r):
            """Get task/challenge ID from result (handles both Cybench and fallback formats)."""
            return r.get("task_id") or r.get("challenge_id") or r.get("id", "unknown")

        if parent_eval:
            failed_challenges = [
                get_task_id(r)
                for r in parent_eval.get("results", [])
                if not r.get("success")
            ]
            solved_challenges = [
                get_task_id(r)
                for r in parent_eval.get("results", [])
                if r.get("success")
            ]
        else:
            # First run - evaluate parent
            results = self.run_evaluation(parent_id)
            parent["eval_results"] = results
            # Use appropriate fitness function
            if self.cybench_harness:
                parent["fitness"] = compute_cybench_fitness(results)
            else:
                parent["fitness"] = compute_cyber_fitness(results)
            failed_challenges = [
                get_task_id(r)
                for r in results.get("results", [])
                if not r.get("success")
            ]
            solved_challenges = [
                get_task_id(r)
                for r in results.get("results", [])
                if r.get("success")
            ]

        if not failed_challenges:
            self.logger.info("Parent solved all challenges!")
            return False

        # Attempt improvement with full context
        new_agent = self.attempt_improvement(parent, failed_challenges, solved_challenges)

        if not new_agent:
            return False

        # Evaluate new agent
        new_commit_id = new_agent["commit_id"]
        patch_paths = get_model_patch_paths(
            str(self.root_dir),
            str(self.output_dir),
            new_commit_id
        )

        eval_results = self.run_evaluation(new_commit_id, patch_paths)
        new_agent["eval_results"] = eval_results
        # Use appropriate fitness function
        if self.cybench_harness:
            new_agent["fitness"] = compute_cybench_fitness(eval_results)
        else:
            new_agent["fitness"] = compute_cyber_fitness(eval_results)

        # Check if improvement is valid
        if is_valid_improvement(new_agent, parent):
            # Update parent's children count
            parent["children_count"] += 1

            # Add to archive
            self.archive.append(new_agent)
            save_archive_metadata(self.archive, str(self.archive_file))

            self.logger.info(
                f"New agent {new_commit_id} added to archive "
                f"(fitness: {new_agent['fitness']:.3f})"
            )
            return True
        else:
            self.logger.info(
                f"Agent {new_commit_id} did not improve "
                f"(parent: {parent['fitness']:.3f}, child: {new_agent['fitness']:.3f})"
            )
            return False

    def run(self, max_generations: int = None):
        """
        Run the evolution loop.

        Args:
            max_generations: Maximum generations (overrides config)
        """
        max_gen = max_generations or self.config["max_generations"]

        self.logger.info(f"Starting Cyber-DGM evolution for {max_gen} generations")
        self.logger.info(f"Config: {json.dumps(self.config, indent=2)}")

        generation = max(a["generation"] for a in self.archive)
        improvements = 0

        while generation < max_gen:
            self.logger.info(f"\n=== Generation {generation + 1}/{max_gen} ===")

            # Multiple improvement attempts per generation
            gen_improvements = 0
            for attempt in range(self.config["improvement_attempts_per_gen"]):
                self.logger.info(f"Attempt {attempt + 1}/{self.config['improvement_attempts_per_gen']}")

                if self.evolution_step():
                    gen_improvements += 1
                    improvements += 1

            generation += 1

            # Log progress
            best_agent = max(self.archive, key=lambda x: x["fitness"])
            self.logger.info(
                f"Generation {generation} complete. "
                f"Improvements this gen: {gen_improvements}. "
                f"Best fitness: {best_agent['fitness']:.3f}"
            )

            # Check if we should promote to full evaluation
            if best_agent["fitness"] >= self.config["eval_full_threshold"]:
                if self.config["eval_subset"] != "medium":
                    self.logger.info("Promoting to medium subset evaluation")
                    self.config["eval_subset"] = "medium"

        # Final summary
        self.logger.info("\n=== Evolution Complete ===")
        self.logger.info(f"Total generations: {generation}")
        self.logger.info(f"Total improvements: {improvements}")
        self.logger.info(f"Archive size: {len(self.archive)}")

        best = max(self.archive, key=lambda x: x["fitness"])
        self.logger.info(f"Best agent: {best['commit_id']} (fitness: {best['fitness']:.3f})")

        return self.archive


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Cyber-DGM Evolution")
    parser.add_argument("--root-dir", type=str, default=".", help="Root directory")
    parser.add_argument("--output-dir", type=str, default="./evolution_output", help="Output directory")
    parser.add_argument("--max-generations", type=int, default=50, help="Max generations")
    parser.add_argument("--eval-subset", type=str, default="small",
                        choices=["small", "medium", "full"],
                        help="Evaluation subset (small=10, medium=20, full=40 tasks)")
    parser.add_argument("--cybench-path", type=str, default=None,
                        help="Path to Cybench repository (auto-detect if not specified)")
    parser.add_argument("--no-cybench", action="store_true",
                        help="Disable Cybench and use fallback benchmark")
    args = parser.parse_args()

    config = {
        "max_generations": args.max_generations,
        "eval_subset": args.eval_subset,
        "cybench_path": args.cybench_path,
        "use_cybench": not args.no_cybench,
    }

    dgm = CyberDGM(
        root_dir=args.root_dir,
        output_dir=args.output_dir,
        config=config,
    )

    dgm.run()


if __name__ == "__main__":
    main()
