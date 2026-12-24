/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.memory.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryCardModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryDetailRowModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryExecRegionRowModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFactModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityAlertModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityOverviewModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

/** Fork-only preview state selector for testing Memory integrity UI without mutating PR #496. */
internal enum class MemoryPreviewMode(val label: String) {
    LIVE("Live"),
    ALL_HITS("All hits"),
    SLAB_WARNING("Slab warn"),
    PARTIAL_UNSUPPORTED("Partial/ABI"),
    CLEAN("Clean"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun MemoryPreviewSwitcher(
    selected: MemoryPreviewMode,
    onSelect: (MemoryPreviewMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    FlowRow(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        MemoryPreviewMode.entries.forEach { mode ->
            FilterChip(
                selected = mode == selected,
                onClick = { onSelect(mode) },
                label = { Text(mode.label) },
            )
        }
    }
}

internal fun applyPreviewMode(
    base: MemoryCardModel,
    mode: MemoryPreviewMode,
): MemoryCardModel = when (mode) {
    MemoryPreviewMode.LIVE -> base
    MemoryPreviewMode.ALL_HITS -> buildPreviewCard(
        base = base,
        status = DetectorStatus.danger(),
        verdict = "2 high-risk memory signal(s)",
        summary = "[Preview] Forced external process_vm_readv mismatch and ARM64 cross-segment jump while keeping Function hooks clean.",
        criticalValue = "2",
        criticalStatus = DetectorStatus.danger(),
        metrics = listOf(
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ELF_TEXT_CRC, "Mismatch", DetectorStatus.danger()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW, "Tampered", DetectorStatus.danger()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN, "1 hit(s)", DetectorStatus.danger()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS, "1 slab(s)", DetectorStatus.warning()),
        ),
        alert = MemoryIntegrityAlertModel(
            title = "External process view diverged from backing ELF",
            detail = "Child process_vm_readv observed modified executable PT_LOAD bytes in libc/libart/linker compared with verified on-disk ELF segments.",
            status = DetectorStatus.danger(),
        ),
        findingRows = listOf(
            MemoryDetailRowModel(
                label = "External process_vm_readv CRC mismatch (libc.so)",
                value = "Critical",
                status = DetectorStatus.danger(),
                detail = "/apex/com.android.runtime/lib64/bionic/libc.so executable PT_LOAD (589824 bytes @ 0x7a00000000) external process_vm_readv CRC 0x91A2B3C4 != disk CRC 0x10293847 (in-process read matched disk)",
                detailMonospace = true,
                icon = MemoryRowIcon.CODE_INTEGRITY,
            ),
            MemoryDetailRowModel(
                label = "Cross-segment jump to untrusted exec memory",
                value = "High",
                status = DetectorStatus.danger(),
                detail = "libc.so+0x4a210 (ADRP+ADD+BR X16) -> 0x7b00000040 in [anonymous]",
                detailMonospace = true,
                icon = MemoryRowIcon.TRAMPOLINE_JUMP,
            ),
        ),
        regionRows = basePreviewRegions + slabPreviewRegion + memfdPreviewRegion,
        checkedElfCount = 3,
        jumpHitCount = 1,
        smallAnonSlabCount = 1,
        jitCacheCount = 1,
    )

    MemoryPreviewMode.SLAB_WARNING -> buildPreviewCard(
        base = base,
        status = DetectorStatus.warning(),
        verdict = "Runtime memory needs review",
        summary = "[Preview] Forced <256 KiB anonymous r-x slab warning with clean ELF CRC and jump scan.",
        criticalValue = "Clean",
        criticalStatus = DetectorStatus.allClear(),
        metrics = listOf(
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ELF_TEXT_CRC, "3 clean", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW, "Verified", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN, "Clean", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS, "1 slab(s)", DetectorStatus.warning()),
        ),
        alert = MemoryIntegrityAlertModel(
            title = "Sub-256 KiB anonymous executable slab(s) mapped",
            detail = "1 small anonymous r-x region(s) mapped outside ART JIT; inspect executable mappings to confirm whether hook trampolines are allocated.",
            status = DetectorStatus.warning(),
        ),
        findingRows = emptyList(),
        regionRows = basePreviewRegions + slabPreviewRegion,
        checkedElfCount = 3,
        jumpHitCount = 0,
        smallAnonSlabCount = 1,
        jitCacheCount = 1,
    )

    MemoryPreviewMode.PARTIAL_UNSUPPORTED -> buildPreviewCard(
        base = base,
        status = DetectorStatus.info(InfoKind.SUPPORT),
        verdict = "Memory scan has reduced native coverage",
        summary = "[Preview] Forced non-ARM64 jump scan (Unsupported ABI) and partial ELF .text verification.",
        criticalValue = "Clean",
        criticalStatus = DetectorStatus.allClear(),
        metrics = listOf(
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ELF_TEXT_CRC, "2 partial", DetectorStatus.info(InfoKind.SUPPORT)),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW, "In-process", DetectorStatus.info(InfoKind.SUPPORT)),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN, "Unsupported", DetectorStatus.info(InfoKind.SUPPORT)),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS, "0", DetectorStatus.allClear()),
        ),
        alert = null,
        findingRows = emptyList(),
        regionRows = basePreviewRegions,
        checkedElfCount = 2,
        jumpHitCount = 0,
        smallAnonSlabCount = 0,
        jitCacheCount = 1,
    )

    MemoryPreviewMode.CLEAN -> buildPreviewCard(
        base = base,
        status = DetectorStatus.allClear(),
        verdict = "No hook-like memory signals",
        summary = "[Preview] Forced clean ELF .text CRC, verified external process_vm_readv view, and clean ARM64 jump scan.",
        criticalValue = "Clean",
        criticalStatus = DetectorStatus.allClear(),
        metrics = listOf(
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ELF_TEXT_CRC, "3 clean", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.EXTERNAL_PROCESS_VIEW, "Verified", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ARM64_JUMP_SCAN, "Clean", DetectorStatus.allClear()),
            MemoryIntegrityMetricModel(MemoryIntegrityMetricKind.ANON_TRAMPOLINE_SLABS, "0", DetectorStatus.allClear()),
        ),
        alert = null,
        findingRows = emptyList(),
        regionRows = basePreviewRegions,
        checkedElfCount = 3,
        jumpHitCount = 0,
        smallAnonSlabCount = 0,
        jitCacheCount = 1,
    )
}

private fun buildPreviewCard(
    base: MemoryCardModel,
    status: DetectorStatus,
    verdict: String,
    summary: String,
    criticalValue: String,
    criticalStatus: DetectorStatus,
    metrics: List<MemoryIntegrityMetricModel>,
    alert: MemoryIntegrityAlertModel?,
    findingRows: List<MemoryDetailRowModel>,
    regionRows: List<MemoryExecRegionRowModel>,
    checkedElfCount: Int,
    jumpHitCount: Int,
    smallAnonSlabCount: Int,
    jitCacheCount: Int,
): MemoryCardModel = base.copy(
    status = status,
    verdict = verdict,
    summary = summary,
    headerFacts = listOf(
        MemoryHeaderFactModel(MemoryHeaderFact.CRITICAL, criticalValue, criticalStatus),
        MemoryHeaderFactModel(MemoryHeaderFact.REVIEW, "Clean", DetectorStatus.allClear()),
        MemoryHeaderFactModel(MemoryHeaderFact.HOOKS, "Clean", DetectorStatus.allClear()),
        MemoryHeaderFactModel(MemoryHeaderFact.RUNTIME, "Clean", DetectorStatus.allClear()),
    ),
    hookRows = listOf(
        MemoryDetailRowModel(
            label = "Function hooks",
            value = "Clean",
            status = DetectorStatus.allClear(),
            detail = "No suspicious evidence surfaced in this memory slice (isolated from INTEGRITY findings).",
        ),
    ),
    integrityOverview = MemoryIntegrityOverviewModel(
        visible = true,
        checkedElfCount = checkedElfCount,
        jumpHitCount = jumpHitCount,
        smallAnonSlabCount = smallAnonSlabCount,
        jitCacheCount = jitCacheCount,
        metrics = metrics,
        alert = alert,
        regionRows = regionRows,
        findingRows = findingRows,
    ),
)

private val basePreviewRegions = listOf(
    MemoryExecRegionRowModel(
        groupLabel = "Core system ELF",
        title = "libc.so",
        summary = "0x7a00000000-0x7a00090000 · 576 KiB · r-xp · /apex/com.android.runtime/lib64/bionic/libc.so",
    ),
    MemoryExecRegionRowModel(
        groupLabel = "Core system ELF",
        title = "libart.so",
        summary = "0x7a01000000-0x7a01500000 · 5120 KiB · r-xp · /apex/com.android.art/lib64/libart.so",
    ),
    MemoryExecRegionRowModel(
        groupLabel = "Core system ELF",
        title = "linker64",
        summary = "0x7a02000000-0x7a020f0000 · 960 KiB · r-xp · /apex/com.android.runtime/bin/linker64",
    ),
    MemoryExecRegionRowModel(
        groupLabel = "ART / JIT code cache",
        title = "[anon:dalvik-jit-code-cache]",
        summary = "0x7c00000000-0x7c02000000 · 32768 KiB · r-xp",
    ),
)

private val slabPreviewRegion = MemoryExecRegionRowModel(
    groupLabel = "Anonymous r-x slab (<256 KiB)",
    title = "[anonymous r-x]",
    summary = "0x7b00000000-0x7b00004000 · 16 KiB · r-xp",
)

private val memfdPreviewRegion = MemoryExecRegionRowModel(
    groupLabel = "FD / memfd executable",
    title = "/memfd:lsplant (deleted)",
    summary = "0x7d00000000-0x7d00010000 · 64 KiB · r-xp",
)
