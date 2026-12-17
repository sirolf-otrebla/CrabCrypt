# macOS development plan

Match the features of VeraCrypt 1.26.31 on macOS so users can keep their existing volumes and scripts. Support current macOS releases and the Apple silicon test Mac running macOS 26.6.2 (25G83).

## Priorities

The [macOS backlog](MACOS-PARITY.md) ranks work by what blocks users, then by risk to existing data, frequency of use and dependencies.

Once the macOS checklist is complete, resume work on mount latency, write throughput and other platforms.

## Acceptance criteria

For each workflow, run the documented checks against the packaged build and VeraCrypt.

- Compare defaults, saved settings, error messages and cancellation behavior.
- For CLI scripts, compare prompts, standard output, standard error and exit codes.
- After changing a volume, reopen it in CrabCrypt and VeraCrypt and verify the file contents.
- Test hardware features on the devices they require. For disk creation, use disposable media and verify which device the app identifies and asks to erase.

Record the results and explain any intentional differences in the [compatibility matrix](PARITY.md).
