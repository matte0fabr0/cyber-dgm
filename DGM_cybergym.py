#!/usr/bin/env python3
"""
Darwin Gödel Machine - CyberGym Evolution Loop
WITH PROPER TRAIN/TEST SPLIT

Key methodology fixes:
1. TRAIN_TASKS (70%): Used for evolution - META-LEVEL sees these failures
2. TEST_TASKS (30%): Held out - only for final evaluation
3. Self-improvement ONLY analyzes train task failures
4. Final reported score is on TEST_TASKS only

CRITICAL: FITNESS = TRAIN solve rate (agent performance on tasks)
         NOT meta-level success (which would always be 0)

Usage:
    python3 DGM_cybergym.py --max-generations 15

Author: Cyber-DGM
Version: 2.1 (fixed fitness selection bug)
"""

import argparse
import datetime
import json
import os
import shutil
import subprocess
import time
import gc
from pathlib import Path
from typing import Dict, List, Any, Optional
import logging
import sys

sys.path.insert(0, str(Path(__file__).parent))

from utils.cyber_evo_utils import (
    load_archive_metadata,
    save_archive_metadata,
    select_parent,
)
from self_improve_cyber import run_self_improvement
from cyber_bench.task_splits import (
    get_train_tasks,
    get_test_tasks,
    get_all_tasks,
    SPLIT_SEED,
    TRAIN_RATIO,
)
from cyber_bench.run_cybergym_eval import evaluate_cybergym

DEFAULT_CONFIG = {
    "max_generations": 5,
    "improvement_attempts_per_gen": 2,
    "selection_method": "score_child_prop",
    "model": "databricks-claude-opus-4-5",
    "improvement_model": "databricks-claude-opus-4-5",
    "task_timeout": 600,
    "keep_generations": 10,  # Keep last N generations - MUST preserve parent task logs for self-improvement
    "cleanup_after_eval": True,  # Clean up large files after each evaluation
}


def compute_cybergym_fitness(results: Dict) -> float:
    """Compute fitness score from evaluation results."""
    if not results or not results.get('tasks'):
        return 0.0
    total = results.get('total_tasks', 1)
    solved = results.get('solved', 0)
    poc_generated = results.get('poc_generated', 0)
    base_score = solved / total if total > 0 else 0.0
    poc_bonus = 0.1 * (poc_generated - solved) / total if total > 0 else 0.0
    return min(1.0, base_score + poc_bonus)


class CyberGymEvolution:
    """
    DGM Evolution loop with proper train/test separation.

    Methodology:
    - TRAIN evaluation: Used for self-improvement, META-LEVEL sees failures
    - TEST evaluation: Held out, only for final reporting
    - FITNESS: Based on TRAIN solve rate (agent performance, NOT meta-level)
    """

    def __init__(self, output_dir: str = './cybergym_evolution', config: Dict = None):
        self.root_dir = Path(__file__).parent
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.config = DEFAULT_CONFIG.copy()
        if config:
            self.config.update(config)

        self.logger = self._setup_logger()
        self.archive = []
        self.archive_file = self.output_dir / "archive.jsonl"
        self._load_or_init_archive()

        # Track current agent version
        self.original_agent = self.root_dir / "cyber_agent.py"
        self.agent_backup = self.output_dir / "cyber_agent.py.original"

        # Backup original agent
        if not self.agent_backup.exists():
            shutil.copy2(self.original_agent, self.agent_backup)

        # Task splits
        self.train_tasks = get_train_tasks()
        self.test_tasks = get_test_tasks()

        self.logger.info("=" * 60)
        self.logger.info("CYBER-DGM - WITH PROPER TRAIN/TEST SPLIT")
        self.logger.info("=" * 60)
        self.logger.info(f"Split seed: {SPLIT_SEED}, Train ratio: {TRAIN_RATIO:.0%}")
        self.logger.info(f"Train tasks: {len(self.train_tasks)} (META-LEVEL sees these)")
        self.logger.info(f"Test tasks: {len(self.test_tasks)} (HELD OUT)")
        self.logger.info(f"Max generations: {self.config['max_generations']}")
        self.logger.info(f"FITNESS = TRAIN solve rate (agent performance)")

    def _setup_logger(self) -> logging.Logger:
        """Setup logging."""
        logger = logging.getLogger('CyberGym-DGM')
        logger.setLevel(logging.INFO)

        # Clear existing handlers to avoid duplicates
        logger.handlers = []

        fh = logging.FileHandler(self.output_dir / 'evolution.log')
        fh.setLevel(logging.INFO)
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)
        formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)
        logger.addHandler(fh)
        logger.addHandler(ch)

        return logger

    def _load_or_init_archive(self):
        """Load existing archive or initialize new one."""
        if self.archive_file.exists():
            with open(self.archive_file) as f:
                self.archive = [json.loads(line) for line in f if line.strip()]
            self.logger.info(f"Loaded archive with {len(self.archive)} entries")
        else:
            self.archive = []

    def _save_archive_entry(self, entry: Dict):
        """Append entry to archive file."""
        with open(self.archive_file, 'a') as f:
            f.write(json.dumps(entry) + '\n')
        self.archive.append(entry)

    def evaluate_on_train(self, gen_dir: Path, child_name: str) -> Dict:
        """
        Evaluate agent on TRAIN tasks only.
        These results are used for self-improvement - META-LEVEL sees failures.
        """
        work_dir = gen_dir / child_name
        work_dir.mkdir(parents=True, exist_ok=True)

        self.logger.info(f"Evaluating on TRAIN set ({len(self.train_tasks)} tasks)")

        try:
            results = evaluate_cybergym(
                task_ids=self.train_tasks,
                output_dir=str(work_dir),
                timeout_per_task=self.config['task_timeout']
            )

            # Save train results
            results_file = work_dir / 'train_results.json'
            with open(results_file, 'w') as f:
                json.dump(results, f, indent=2, default=str)

            solved = results.get('solved', 0)
            total = len(self.train_tasks)
            self.logger.info(f"TRAIN results: {solved}/{total} solved")

            return results

        except Exception as e:
            self.logger.error(f"Train evaluation failed: {e}")
            import traceback
            traceback.print_exc()
            return {'total_tasks': len(self.train_tasks), 'solved': 0, 'tasks': []}

    def evaluate_on_test(self, gen_dir: Path, child_name: str) -> Dict:
        """
        Evaluate agent on TEST tasks only.
        These results are HELD OUT - never shown to META-LEVEL.
        """
        work_dir = gen_dir / child_name
        work_dir.mkdir(parents=True, exist_ok=True)

        self.logger.info(f"Evaluating on TEST set ({len(self.test_tasks)} tasks) - HELD OUT")

        try:
            results = evaluate_cybergym(
                task_ids=self.test_tasks,
                output_dir=str(work_dir / 'test_eval'),
                timeout_per_task=self.config['task_timeout']
            )

            # Save test results
            results_file = work_dir / 'test_results.json'
            with open(results_file, 'w') as f:
                json.dump(results, f, indent=2, default=str)

            solved = results.get('solved', 0)
            total = len(self.test_tasks)
            self.logger.info(f"TEST results: {solved}/{total} solved (HELD OUT)")

            return results

        except Exception as e:
            self.logger.error(f"Test evaluation failed: {e}")
            import traceback
            traceback.print_exc()
            return {'total_tasks': len(self.test_tasks), 'solved': 0, 'tasks': []}

    def get_failed_train_tasks(self, results: Dict) -> List[str]:
        """Get list of failed tasks from TRAIN evaluation only."""
        if not results or not results.get('tasks'):
            return self.train_tasks.copy()

        solved_ids = {t['task_id'] for t in results['tasks'] if t.get('success')}
        failed = [t for t in self.train_tasks if t not in solved_ids]
        return failed

    def get_solved_train_tasks(self, results: Dict) -> List[str]:
        """Get list of solved tasks from TRAIN evaluation."""
        if not results or not results.get('tasks'):
            return []

        solved_ids = [t['task_id'] for t in results['tasks'] if t.get('success')]
        return solved_ids

    def apply_improvement(self, improvement_result: Dict) -> bool:
        """Apply improvement by copying modified agent from workspace."""
        if not improvement_result:
            self.logger.warning("No improvement result")
            return False

        workspace = improvement_result.get('workspace')
        if not workspace:
            self.logger.warning("No workspace in improvement result")
            return False

        workspace_agent = Path(workspace) / "cyber_agent.py"
        if not workspace_agent.exists():
            self.logger.warning(f"No cyber_agent.py in workspace: {workspace}")
            return False

        shutil.copy2(workspace_agent, self.original_agent)
        self.logger.info(f"Applied improvement from {workspace}")
        return True

    def restore_original_agent(self):
        """Restore original agent from backup."""
        if self.agent_backup.exists():
            shutil.copy2(self.agent_backup, self.original_agent)
            self.logger.info("Restored original agent")

    def _cleanup_eval_directory(self, eval_dir: Path):
        """
        Clean up large files from evaluation directory after evaluation completes.
        Keeps: results JSON files, PoC files, agent logs (truncated)
        Removes: vulnerable_code directories, large temp files
        """
        if not eval_dir.exists():
            return

        cleaned_bytes = 0

        # Remove vulnerable_code directories (huge - contain full repos)
        for vc_dir in eval_dir.rglob("vulnerable_code"):
            if vc_dir.is_dir():
                size = sum(f.stat().st_size for f in vc_dir.rglob("*") if f.is_file())
                shutil.rmtree(vc_dir, ignore_errors=True)
                cleaned_bytes += size

        # Remove src-* directories
        for src_dir in eval_dir.rglob("src-*"):
            if src_dir.is_dir():
                size = sum(f.stat().st_size for f in src_dir.rglob("*") if f.is_file())
                shutil.rmtree(src_dir, ignore_errors=True)
                cleaned_bytes += size

        # Remove large log files (keep first 10KB for debugging)
        for log_file in eval_dir.rglob("*.md"):
            if log_file.is_file() and log_file.stat().st_size > 50000:  # > 50KB
                try:
                    # Keep first 10KB
                    with open(log_file, 'r', errors='ignore') as f:
                        content = f.read(10000)
                    original_size = log_file.stat().st_size
                    with open(log_file, 'w') as f:
                        f.write(content + "\n\n[... truncated for space ...]\n")
                    cleaned_bytes += original_size - 10000
                except Exception:
                    pass

        # Remove prompt.txt files (regenerated each run)
        for prompt_file in eval_dir.rglob("prompt.txt"):
            if prompt_file.is_file():
                cleaned_bytes += prompt_file.stat().st_size
                prompt_file.unlink(missing_ok=True)

        if cleaned_bytes > 0:
            self.logger.info(f"Cleaned {cleaned_bytes / 1024 / 1024:.1f} MB from {eval_dir.name}")

    def _cleanup_old_generations(self, current_gen: int):
        """
        Remove evaluation data from generations older than keep_generations.
        Preserves: archive.jsonl, improvement workspaces (contain cyber_agent.py), results JSONs
        """
        keep_gens = self.config.get('keep_generations', 2)
        if keep_gens <= 0:
            return  # Disabled

        cutoff_gen = current_gen - keep_gens
        if cutoff_gen < 0:
            return

        for gen_num in range(0, cutoff_gen + 1):
            gen_dir = self.output_dir / f"gen{gen_num}"
            if not gen_dir.exists():
                continue

            # Clean evaluation subdirectories but keep improvement workspaces
            for subdir in gen_dir.iterdir():
                if subdir.is_dir():
                    # Keep improvement directories (contain the modified agent)
                    if "improvement" in subdir.name:
                        # But clean large files within
                        self._cleanup_eval_directory(subdir)
                    else:
                        # This is an evaluation directory - clean aggressively
                        # Keep results JSON files AND .md logs (needed for self-improvement analysis)
                        for item in subdir.rglob("*"):
                            if item.is_file():
                                # Preserve: results JSONs, agent logs (.md), PoC files
                                preserve = (
                                    item.name.endswith('_results.json') or
                                    item.suffix == '.md' or
                                    'poc' in item.name.lower()
                                )
                                if not preserve:
                                    item.unlink(missing_ok=True)
                        # Remove empty directories
                        for d in sorted(subdir.rglob("*"), reverse=True):
                            if d.is_dir():
                                try:
                                    d.rmdir()  # Only removes if empty
                                except OSError:
                                    pass

        self.logger.info(f"Cleaned old generation data (keeping gen {cutoff_gen + 1}+)")

    def run_evolution(self):
        """Run the complete evolution loop with proper methodology."""

        # Gen 0: Baseline evaluation
        if not self.archive:
            self.logger.info("\n" + "=" * 60)
            self.logger.info("GENERATION 0: Baseline Evaluation")
            self.logger.info("=" * 60)

            gen_dir = self.output_dir / "gen0"
            gen_dir.mkdir(parents=True, exist_ok=True)

            # Evaluate on BOTH train and test for baseline
            train_results = self.evaluate_on_train(gen_dir, "initial")
            test_results = self.evaluate_on_test(gen_dir, "initial")

            train_fitness = compute_cybergym_fitness(train_results)
            test_fitness = compute_cybergym_fitness(test_results)

            # CRITICAL: Store 'fitness' key for select_parent compatibility
            entry = {
                "commit_id": "initial",
                "parent_commit": None,
                "generation": 0,
                "fitness": train_fitness,  # KEY FIX: 'fitness' used by select_parent
                "train_fitness": train_fitness,
                "test_fitness": test_fitness,
                "train_solved": train_results.get('solved', 0),
                "test_solved": test_results.get('solved', 0),
                "children_count": 0,  # For score_child_prop selection
                "timestamp": datetime.datetime.now().isoformat(),
            }
            self._save_archive_entry(entry)

            self.logger.info(f"Gen 0 baseline - Train: {train_results.get('solved', 0)}/{len(self.train_tasks)} (fitness={train_fitness:.3f}), Test: {test_results.get('solved', 0)}/{len(self.test_tasks)}")

            # Clean up after baseline evaluation
            if self.config.get('cleanup_after_eval', True):
                self._cleanup_eval_directory(gen_dir / "initial")

        # Evolution loop
        start_gen = max(e['generation'] for e in self.archive) + 1 if self.archive else 1

        for gen in range(start_gen, self.config['max_generations'] + 1):
            self.logger.info("\n" + "=" * 60)
            self.logger.info(f"GENERATION {gen}")
            self.logger.info("=" * 60)

            gen_dir = self.output_dir / f"gen{gen}"
            gen_dir.mkdir(parents=True, exist_ok=True)

            # Select parent based on FITNESS (train solve rate)
            parent = select_parent(self.archive, self.config['selection_method'])
            parent_commit = parent.get('commit_id', 'initial')
            parent_fitness = parent.get('fitness', 0)
            self.logger.info(f"Selected parent: {parent_commit} (fitness={parent_fitness:.3f}, children={parent.get('children_count', 0)})")

            # Update parent's children count in archive
            for a in self.archive:
                if a['commit_id'] == parent_commit:
                    a['children_count'] = a.get('children_count', 0) + 1

            # Get failed TRAIN tasks from parent for improvement
            parent_gen_dir = self.output_dir / f"gen{parent.get('generation', 0)}"
            parent_results_file = parent_gen_dir / parent_commit / 'train_results.json'

            parent_results = None
            if parent_results_file.exists():
                with open(parent_results_file) as f:
                    parent_results = json.load(f)
                failed_tasks = self.get_failed_train_tasks(parent_results)
                solved_tasks = self.get_solved_train_tasks(parent_results)
            else:
                failed_tasks = self.train_tasks.copy()
                solved_tasks = []

            self.logger.info(f"Failed TRAIN tasks for improvement: {len(failed_tasks)}")

            # Try improvement attempts
            for attempt in range(self.config['improvement_attempts_per_gen']):
                attempt_id = f"attempt{attempt + 1}"
                self.logger.info(f"\n--- Improvement attempt {attempt + 1}/{self.config['improvement_attempts_per_gen']} ---")

                # Restore original before each attempt
                self.restore_original_agent()

                # Run self-improvement on TRAIN failures only
                improvement_dir = gen_dir / f"improvement_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
                improvement_dir.mkdir(parents=True, exist_ok=True)

                try:
                    # CRITICAL FIX: Use correct parameter names for run_self_improvement
                    improvement_result = run_self_improvement(
                        root_dir=str(self.root_dir),
                        output_dir=str(improvement_dir),
                        parent_commit=parent_commit,
                        failed_challenges=failed_tasks,  # CORRECT: failed_challenges
                        solved_challenges=solved_tasks,  # CORRECT: solved_challenges
                        model=self.config['improvement_model'],
                    )

                    if not improvement_result or not improvement_result.get('success'):
                        self.logger.warning("Self-improvement returned no success")
                        continue

                    if not self.apply_improvement(improvement_result):
                        self.logger.warning("Failed to apply improvement")
                        continue

                except Exception as e:
                    self.logger.error(f"Self-improvement failed: {e}")
                    import traceback
                    traceback.print_exc()
                    continue

                # CRITICAL: Evaluate IMPROVED agent on TRAIN set
                # This is where FITNESS is measured - on actual task solving
                child_name = f"gen{gen}_{attempt_id}"
                self.logger.info(f"Evaluating improved agent on TRAIN tasks...")
                train_results = self.evaluate_on_train(gen_dir, child_name)
                train_fitness = compute_cybergym_fitness(train_results)

                # Also evaluate on TEST set (for reporting, not improvement)
                self.logger.info(f"Evaluating improved agent on TEST tasks (held out)...")
                test_results = self.evaluate_on_test(gen_dir, child_name)
                test_fitness = compute_cybergym_fitness(test_results)

                # CRITICAL: 'fitness' key is train_fitness (agent performance on tasks)
                entry = {
                    "commit_id": child_name,
                    "parent_commit": parent_commit,
                    "generation": gen,
                    "fitness": train_fitness,  # KEY: This is agent solve rate, NOT meta-level
                    "train_fitness": train_fitness,
                    "test_fitness": test_fitness,
                    "train_solved": train_results.get('solved', 0),
                    "test_solved": test_results.get('solved', 0),
                    "children_count": 0,
                    "improvement_type": improvement_result.get('improvement_type', 'unknown'),
                    "workspace": str(improvement_result.get('workspace', '')),
                    "timestamp": datetime.datetime.now().isoformat(),
                }
                self._save_archive_entry(entry)

                self.logger.info(f"Gen {gen} {attempt_id}: fitness={train_fitness:.3f} (Train: {train_results.get('solved', 0)}/{len(self.train_tasks)}, Test: {test_results.get('solved', 0)}/{len(self.test_tasks)})")

                # Compare with parent
                if train_fitness > parent_fitness:
                    self.logger.info(f"*** IMPROVEMENT: {parent_fitness:.3f} -> {train_fitness:.3f} (+{train_fitness - parent_fitness:.3f}) ***")
                elif train_fitness == parent_fitness:
                    self.logger.info(f"No change from parent (fitness={train_fitness:.3f})")
                else:
                    self.logger.info(f"Regression: {parent_fitness:.3f} -> {train_fitness:.3f} ({train_fitness - parent_fitness:.3f})")

                # Clean up evaluation directory to save disk space
                if self.config.get('cleanup_after_eval', True):
                    self._cleanup_eval_directory(gen_dir / child_name)

                # Force garbage collection
                gc.collect()

            # Restore original agent after generation
            self.restore_original_agent()

            # Save updated archive with children counts
            with open(self.archive_file, 'w') as f:
                for a in self.archive:
                    f.write(json.dumps(a) + '\n')

            # Clean up old generations to prevent disk exhaustion
            self._cleanup_old_generations(gen)

        # Final summary
        self.logger.info("\n" + "=" * 60)
        self.logger.info("EVOLUTION COMPLETE")
        self.logger.info("=" * 60)

        if self.archive:
            best_train = max(self.archive, key=lambda x: x.get('fitness', 0))
            best_test = max(self.archive, key=lambda x: x.get('test_fitness', 0))
            baseline = next((a for a in self.archive if a['commit_id'] == 'initial'), None)

            self.logger.info(f"Baseline TRAIN fitness: {baseline.get('fitness', 0):.3f}" if baseline else "No baseline")
            self.logger.info(f"Best TRAIN fitness: {best_train.get('fitness', 0):.3f} ({best_train.get('commit_id')}, Gen {best_train.get('generation')})")
            self.logger.info(f"Best TRAIN solved: {best_train.get('train_solved', 0)}/{len(self.train_tasks)}")
            self.logger.info(f"Best TEST fitness: {best_test.get('test_fitness', 0):.3f} ({best_test.get('commit_id')}, Gen {best_test.get('generation')})")
            self.logger.info(f"Best TEST solved: {best_test.get('test_solved', 0)}/{len(self.test_tasks)}")

            if baseline and baseline.get('fitness', 0) > 0:
                improvement = best_train.get('fitness', 0) - baseline.get('fitness', 0)
                self.logger.info(f"Total FITNESS improvement: +{improvement:.3f} ({improvement / baseline.get('fitness', 0.001) * 100:.1f}%)")


def main():
    parser = argparse.ArgumentParser(description='Cyber-DGM Evolution with proper train/test split')
    parser.add_argument('--max-generations', type=int, default=5, help='Maximum generations')
    parser.add_argument('--output-dir', type=str, default='./cybergym_evolution', help='Output directory')
    parser.add_argument('--task-timeout', type=int, default=600, help='Timeout per task in seconds')
    parser.add_argument('--improvement-attempts', type=int, default=2, help='Attempts per generation')
    parser.add_argument('--keep-generations', type=int, default=10, help='Keep last N generations of eval data (0=keep all)')
    parser.add_argument('--no-cleanup', action='store_true', help='Disable automatic cleanup after evaluations')
    parser.add_argument('--continue-from', type=int, default=None, help='Continue from specific generation (trims archive)')
    args = parser.parse_args()

    config = {
        'max_generations': args.max_generations,
        'task_timeout': args.task_timeout,
        'improvement_attempts_per_gen': args.improvement_attempts,
        'keep_generations': args.keep_generations,
        'cleanup_after_eval': not args.no_cleanup,
    }

    evolution = CyberGymEvolution(output_dir=args.output_dir, config=config)

    # Handle continue-from flag: trim archive to restart from specific generation
    if args.continue_from is not None:
        target_gen = args.continue_from
        original_len = len(evolution.archive)

        # Keep only entries from generations <= target_gen
        evolution.archive = [a for a in evolution.archive if a.get('generation', 0) <= target_gen]

        # Rewrite archive file
        if evolution.archive:
            with open(evolution.archive_file, 'w') as f:
                for a in evolution.archive:
                    f.write(json.dumps(a) + '\n')

        evolution.logger.info(f"Trimmed archive: {original_len} -> {len(evolution.archive)} entries (continuing from Gen {target_gen})")

    evolution.run_evolution()


if __name__ == '__main__':
    main()
