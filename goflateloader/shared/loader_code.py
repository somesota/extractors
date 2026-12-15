"""The code around the decoder: the call that enters the payload, and the markers that separate the builds.

The order is the same in every build: decode, map, enter the payload (the handover), then run the decoy program.
"""

from typing import Optional

from .go_program import GoProgram

# Optional mapping steps: activation context (two functions), thread data, exception table of the payload
EXTRA_STEP_APIS = {"ActivateActCtx", "CreateActCtxW", "NtQueryInformationThread", "RtlAddFunctionTable"}
NEEDED_API = "VirtualAlloc"  # every build allocates memory with it: if its name is not there, the names are hidden
HIDDEN_NAMES = "not visible"
EXCEPTION_HANDLER_API = "AddVectoredExceptionHandler"
# Some builds set the security cookie of the payload, the random number that its compiler uses to detect stack overflows.
# If no random value can be made, they write 0xDEADBEEFCAFEBABE. In memory: one piece on x64, two halves on x86
COOKIE_FALLBACK = {8: [b"\xbe\xba\xfe\xca\xef\xbe\xad\xde"], 4: [b"\xbe\xba\xfe\xca", b"\xef\xbe\xad\xde"]}
INFINITE_DELAY = 0xFFFFFFFF


class LoaderCode:
    """The host: the function that maps the payload and hands over to it. It is main.main or the one with the copy."""

    def __init__(self, program: GoProgram, copy_address: int) -> None:
        self.program = program
        self.host: Optional[int] = None
        self.handover_address: Optional[int] = None
        self.handover = ""
        hosts = [start for start in program.own if program.name_at(start) == "main.main"]
        hosts += [start for start in program.own if program.function_at(start) == program.function_at(copy_address)]
        for host in hosts:
            if not self.handover_address:
                self.find_handover(host)

    def find_handover(self, host: int) -> None:
        """The call that enters the payload, with its arguments: the only raw system call of the host.

        If there are several, it is the only one without arguments: V2g also makes a system call to protect the payload.
        """
        raw_calls = [(*call, self.raw_call_name(call[1], call[2])) for call in self.program.own[host].calls]
        raw_calls = [call for call in raw_calls if call[-1]]
        if len(raw_calls) > 1:
            raw_calls = [call for call in raw_calls if not any(call[2])]
        if len(raw_calls) != 1:
            return
        self.host = host
        self.handover_address, _, constants, name = raw_calls[0]
        arguments = constants[-4:] if name == "syscall.Syscall" else [c for c in constants if c]
        self.handover = f"{name.removeprefix('syscall.')}({','.join(map(str, arguments))})"

    def raw_call_name(self, target: int, constants: list) -> str:
        """The name of the function that a call reaches, if it makes a raw system call, or an empty text.

        Without names, only the handover of V0 and V1 can be told: its constant arguments are 1, 2, 3 and 4.
        """
        if not self.program.has_names:
            return "syscall.Syscall" if target not in self.program.own and constants == [1, 2, 3, 4] else ""
        name = self.program.name_at(target)
        return name if name in ("syscall.Syscall", "syscall.SyscallN") else ""

    def read_markers(self) -> dict:
        """The points that separate the builds: see the table in builds/detect.py."""
        apis = self.apis_used()
        code = b"".join(self.program.code(start) for start in self.program.own)
        return {
            "handover": self.handover,
            "extra_steps": self.read_extra_steps(apis),
            "cookie_fallback": all(part in code for part in COOKIE_FALLBACK[self.program.file.word]),
            "exception_handler": EXCEPTION_HANDLER_API in apis,
            "endless_wait": self.waits_forever(),
        }

    def read_extra_steps(self, apis: set) -> str:
        steps = EXTRA_STEP_APIS & apis
        if steps == EXTRA_STEP_APIS:
            return "all"
        if not steps and NEEDED_API not in apis and not self.names_in_code(NEEDED_API):
            return HIDDEN_NAMES
        return ",".join(sorted(steps)) or "none"

    def names_in_code(self, name: str) -> bool:
        """Whether the program's own code refers to this text: the older builds give it to a LazyProc made on the heap."""
        targets = {target for facts in self.program.own.values() for _, target in facts.references}
        return any(self.program.file.read(target, len(name)) == name.encode() for target in targets)

    def apis_used(self) -> set:
        """Windows functions that the code uses. The set-up code only links them: a linked one may never be called."""
        setup = self.setup_functions()
        return {
            self.program.api_name(target)
            for start, facts in self.program.own.items()
            if start not in setup
            for _, target in facts.references
        }

    def waits_forever(self) -> bool:
        """Whether an API is called with the infinite delay once the payload has returned. Without names, any function."""
        return any(
            INFINITE_DELAY in constants
            and (not self.program.has_names or self.program.name_at(target) == "syscall.(*LazyProc).Call")
            for address, target, constants in self.program.own[self.host].calls
            if address > self.handover_address
        )

    def functions_before_handover(self) -> set:
        """Functions that the loader itself needs: called from the host before the handover, or used by the set-up."""
        own = self.program.own
        pending = [target for address, target, _ in own[self.host].calls if address < self.handover_address]
        for start in self.setup_functions():
            pending += [start, *(target for _, target in own[start].references)]
        return self.reach(pending) - {self.host}

    def setup_functions(self) -> set:
        """main.init, which runs before main.main. Without names: not used by the package, and does not lead to the host."""
        own = self.program.own
        if self.program.has_names:
            return {start for start in own if self.program.name_at(start).startswith("main.init")}
        used = {target for facts in own.values() for _, target, _ in facts.calls}
        for facts in own.values():  # a function given as a value is reached through a pointer
            used |= {self.program.file.pointer(target) for _, target in facts.references}
        return {start for start in own if start not in used and self.host not in self.reach([start])}

    def reach(self, pending: list) -> set:
        """Functions of the package among these, and all those that they call. What the host calls is not followed."""
        own = self.program.own
        reached: set = set()
        while pending:
            start = pending.pop()
            if start in own and start not in reached:
                reached.add(start)
                pending += [target for _, target, _ in own[start].calls] if start != self.host else []
        return reached
