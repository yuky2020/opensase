import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

/// Rounds [rawMax] up to a clean axis ceiling so grid labels stay legible.
double niceAxisMax(double rawMax, {bool isBytes = false}) {
  if (rawMax <= 0) return 1;
  if (isBytes) {
    var scale = 1.0;
    var scaled = rawMax;
    while (scaled >= 1024 && scale < 1024.0 * 1024 * 1024 * 1024) {
      scaled /= 1024;
      scale *= 1024;
    }
    const steps = <double>[1, 2, 4, 5, 8, 10, 20, 25, 50, 100, 200, 250, 500, 1024];
    for (final s in steps) {
      if (scaled <= s) return s * scale;
    }
    return scaled.ceilToDouble() * scale;
  }
  if (rawMax <= 2) return 2;
  if (rawMax <= 4) return 4;
  final exp = (math.log(rawMax) / math.ln10).floor();
  final mag = math.pow(10, exp).toDouble();
  final norm = rawMax / mag;
  const steps = <double>[1, 2, 4, 5, 8, 10];
  for (final s in steps) {
    if (norm <= s) return s * mag;
  }
  return 10 * mag;
}

/// Legend entry pairing a theme color swatch with a visible text label.
class ChartLegendItem {
  const ChartLegendItem({required this.color, required this.label});

  final Color color;
  final String label;
}

/// Wrapping legend row used beneath or above charts so color is never the only signal.
class ChartLegend extends StatelessWidget {
  const ChartLegend({super.key, required this.items});

  final List<ChartLegendItem> items;

  @override
  Widget build(BuildContext context) {
    final style = Theme.of(context).textTheme.labelMedium;
    return Wrap(
      spacing: 16,
      runSpacing: 6,
      children: [
        for (final item in items)
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 10,
                height: 10,
                decoration: BoxDecoration(color: item.color, borderRadius: BorderRadius.circular(3)),
              ),
              const SizedBox(width: 6),
              Flexible(
                child: Text(item.label, style: style, softWrap: true),
              ),
            ],
          ),
      ],
    );
  }
}

class _ChartReadout extends StatelessWidget {
  const _ChartReadout({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final style = Theme.of(context).textTheme.bodySmall?.copyWith(
      color: scheme.onSurface,
      fontWeight: FontWeight.w500,
    );
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Text(text, style: style, softWrap: true),
    );
  }
}

/// Visual mode for [TimeSeriesBarChart].
enum TimeSeriesBarStyle { grouped, stacked }

/// One interval (hour or day) rendered by [TimeSeriesBarChart].
class TimeSeriesBarPoint {
  const TimeSeriesBarPoint({
    required this.axisLabel,
    required this.primary,
    required this.secondary,
    required this.hasData,
    required this.tooltip,
  });

  final String axisLabel;
  final double primary;
  final double secondary;
  final bool hasData;
  final String tooltip;
}

/// Grouped or stacked vertical bar chart rendered with [CustomPainter].
class TimeSeriesBarChart extends StatefulWidget {
  const TimeSeriesBarChart({
    super.key,
    required this.points,
    required this.style,
    required this.primaryColor,
    required this.secondaryColor,
    required this.primaryLabel,
    required this.secondaryLabel,
    required this.formatAxisValue,
    required this.semanticsLabel,
    this.isBytes = false,
    this.animationKey,
    this.height = 196,
  });

  final List<TimeSeriesBarPoint> points;
  final TimeSeriesBarStyle style;
  final Color primaryColor;
  final Color secondaryColor;
  final String primaryLabel;
  final String secondaryLabel;
  final String Function(double value) formatAxisValue;
  final String semanticsLabel;
  final bool isBytes;
  final Object? animationKey;
  final double height;

  @override
  State<TimeSeriesBarChart> createState() => _TimeSeriesBarChartState();
}

class _TimeSeriesBarChartState extends State<TimeSeriesBarChart> with SingleTickerProviderStateMixin {
  late final AnimationController _controller;
  late final CurvedAnimation _progress;
  var _started = false;
  int? _tappedIndex;
  int? _hoveredIndex;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 420));
    _progress = CurvedAnimation(parent: _controller, curve: Curves.easeOutCubic);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final disable = MediaQuery.disableAnimationsOf(context);
    if (!_started) {
      _started = true;
      if (disable) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else if (disable && _controller.isAnimating) {
      _controller.value = 1.0;
    }
  }

  @override
  void didUpdateWidget(covariant TimeSeriesBarChart oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.animationKey != oldWidget.animationKey) {
      _tappedIndex = null;
      _hoveredIndex = null;
      if (MediaQuery.disableAnimationsOf(context)) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else {
      if (_tappedIndex != null && _tappedIndex! >= widget.points.length) _tappedIndex = null;
      if (_hoveredIndex != null && _hoveredIndex! >= widget.points.length) _hoveredIndex = null;
    }
  }

  @override
  void dispose() {
    _progress.dispose();
    _controller.dispose();
    super.dispose();
  }

  double _computeAxisMax() {
    var rawMax = 0.0;
    for (final p in widget.points) {
      if (!p.hasData) continue;
      final v = widget.style == TimeSeriesBarStyle.stacked ? p.primary + p.secondary : math.max(p.primary, p.secondary);
      if (v > rawMax) rawMax = v;
    }
    return niceAxisMax(rawMax, isBytes: widget.isBytes);
  }

  int? _hitIndex(Offset localPosition, Rect plotRect) {
    if (widget.points.isEmpty || plotRect.width <= 0) return null;
    if (localPosition.dx < plotRect.left || localPosition.dx > plotRect.right) return null;
    if (localPosition.dy < plotRect.top - 4 || localPosition.dy > plotRect.bottom + 24) return null;
    final ratio = (localPosition.dx - plotRect.left) / plotRect.width;
    return (ratio * widget.points.length).floor().clamp(0, widget.points.length - 1);
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final textScaler = MediaQuery.textScalerOf(context);
    final axisStyle = (theme.textTheme.labelSmall ?? const TextStyle(fontSize: 11)).copyWith(
      color: scheme.onSurfaceVariant,
    );
    final axisMax = _computeAxisMax();
    final activeIndex = _hoveredIndex ?? _tappedIndex;
    final activePoint = activeIndex != null && activeIndex < widget.points.length ? widget.points[activeIndex] : null;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        ChartLegend(
          items: [
            ChartLegendItem(color: widget.primaryColor, label: widget.primaryLabel),
            ChartLegendItem(color: widget.secondaryColor, label: widget.secondaryLabel),
          ],
        ),
        if (activePoint != null) ...[
          const SizedBox(height: 8),
          _ChartReadout(text: activePoint.tooltip),
        ],
        const SizedBox(height: 12),
        Semantics(
          label: widget.semanticsLabel,
          excludeSemantics: true,
          child: LayoutBuilder(
            builder: (context, constraints) {
              final chartSize = Size(constraints.maxWidth, widget.height);
              final metrics = _TimeSeriesMetrics.compute(
                size: chartSize,
                axisMax: axisMax,
                formatAxisValue: widget.formatAxisValue,
                axisStyle: axisStyle,
                textScaler: textScaler,
              );
              return MouseRegion(
                onHover: (event) {
                  final idx = _hitIndex(event.localPosition, metrics.plotRect);
                  if (idx != _hoveredIndex) setState(() => _hoveredIndex = idx);
                },
                onExit: (_) {
                  if (_hoveredIndex != null) setState(() => _hoveredIndex = null);
                },
                child: GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTapUp: (details) {
                    final idx = _hitIndex(details.localPosition, metrics.plotRect);
                    setState(() {
                      if (idx == null || idx == _tappedIndex) {
                        _tappedIndex = null;
                      } else {
                        _tappedIndex = idx;
                      }
                    });
                  },
                  child: SizedBox(
                    width: chartSize.width,
                    height: chartSize.height,
                    child: AnimatedBuilder(
                      animation: _progress,
                      builder: (context, _) => CustomPaint(
                        size: chartSize,
                        painter: _TimeSeriesBarPainter(
                          points: widget.points,
                          style: widget.style,
                          primaryColor: widget.primaryColor,
                          secondaryColor: widget.secondaryColor,
                          gridColor: scheme.outlineVariant.withValues(alpha: 0.55),
                          highlightColor: scheme.primary.withValues(alpha: 0.10),
                          axisStyle: axisStyle,
                          textScaler: textScaler,
                          axisMax: axisMax,
                          metrics: metrics,
                          progress: _progress.value,
                          selectedIndex: activeIndex,
                        ),
                      ),
                    ),
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }
}

class _TimeSeriesMetrics {
  const _TimeSeriesMetrics({
    required this.plotRect,
    required this.yLabels,
    required this.yLabelHeight,
    required this.xLabelHeight,
  });

  final Rect plotRect;
  final List<String> yLabels;
  final double yLabelHeight;
  final double xLabelHeight;

  static TextPainter _measure(String text, TextStyle style, TextScaler textScaler) => TextPainter(
    text: TextSpan(text: text, style: style),
    textDirection: TextDirection.ltr,
    textScaler: textScaler,
    maxLines: 1,
  )..layout();

  static _TimeSeriesMetrics compute({
    required Size size,
    required double axisMax,
    required String Function(double) formatAxisValue,
    required TextStyle axisStyle,
    required TextScaler textScaler,
  }) {
    final labels = [
      formatAxisValue(0),
      formatAxisValue(axisMax / 2),
      formatAxisValue(axisMax),
    ];
    var maxW = 0.0;
    var labelH = 14.0;
    for (final text in labels) {
      final tp = _measure(text, axisStyle, textScaler);
      if (tp.width > maxW) maxW = tp.width;
      if (tp.height > labelH) labelH = tp.height;
    }
    final maxLeft = size.width * 0.38;
    final left = (maxW + 8).clamp(24.0, math.max(24.0, maxLeft)).toDouble();
    final top = (labelH / 2) + 4;
    final bottom = labelH + 10;
    const right = 6.0;
    final plotRect = Rect.fromLTRB(
      left,
      top,
      math.max(left, size.width - right),
      math.max(top, size.height - bottom),
    );
    return _TimeSeriesMetrics(plotRect: plotRect, yLabels: labels, yLabelHeight: labelH, xLabelHeight: labelH);
  }
}

class _TimeSeriesBarPainter extends CustomPainter {
  const _TimeSeriesBarPainter({
    required this.points,
    required this.style,
    required this.primaryColor,
    required this.secondaryColor,
    required this.gridColor,
    required this.highlightColor,
    required this.axisStyle,
    required this.textScaler,
    required this.axisMax,
    required this.metrics,
    required this.progress,
    required this.selectedIndex,
  });

  final List<TimeSeriesBarPoint> points;
  final TimeSeriesBarStyle style;
  final Color primaryColor;
  final Color secondaryColor;
  final Color gridColor;
  final Color highlightColor;
  final TextStyle axisStyle;
  final TextScaler textScaler;
  final double axisMax;
  final _TimeSeriesMetrics metrics;
  final double progress;
  final int? selectedIndex;

  @override
  void paint(Canvas canvas, Size size) {
    final plot = metrics.plotRect;
    if (plot.width <= 4 || plot.height <= 4 || points.isEmpty) return;

    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 1;

    final showMidTick = plot.height >= metrics.yLabelHeight * 2.8;
    final ticks = <(double frac, String label)>[
      (0.0, metrics.yLabels[0]),
      if (showMidTick) (0.5, metrics.yLabels[1]),
      (1.0, metrics.yLabels[2]),
    ];

    final maxYLabelWidth = math.max(0.0, plot.left - 8);
    for (final (frac, label) in ticks) {
      final y = plot.bottom - plot.height * frac;
      canvas.drawLine(Offset(plot.left, y), Offset(plot.right, y), gridPaint);
      final tp = TextPainter(
        text: TextSpan(text: label, style: axisStyle),
        textDirection: TextDirection.ltr,
        textScaler: textScaler,
        maxLines: 1,
        ellipsis: '…',
      )..layout(maxWidth: maxYLabelWidth);
      tp.paint(canvas, Offset(plot.left - 8 - tp.width, y - tp.height / 2));
    }

    final slotWidth = plot.width / points.length;

    if (selectedIndex != null && selectedIndex! >= 0 && selectedIndex! < points.length) {
      final bandLeft = plot.left + selectedIndex! * slotWidth;
      final bandPaint = Paint()..color = highlightColor;
      canvas.drawRRect(
        RRect.fromRectAndRadius(
          Rect.fromLTWH(bandLeft, plot.top, slotWidth, plot.height),
          const Radius.circular(6),
        ),
        bandPaint,
      );
    }

    final primaryPaint = Paint()..color = primaryColor;
    final secondaryPaint = Paint()..color = secondaryColor;

    for (var i = 0; i < points.length; i++) {
      final p = points[i];
      if (!p.hasData) continue;
      final slotLeft = plot.left + i * slotWidth;
      if (style == TimeSeriesBarStyle.grouped) {
        _paintGroupedSlot(canvas, plot, slotLeft, slotWidth, p, primaryPaint, secondaryPaint);
      } else {
        _paintStackedSlot(canvas, plot, slotLeft, slotWidth, p, primaryPaint, secondaryPaint);
      }
    }

    _paintXAxisLabels(canvas, size, plot, slotWidth);
  }

  void _paintGroupedSlot(
    Canvas canvas,
    Rect plot,
    double slotLeft,
    double slotWidth,
    TimeSeriesBarPoint p,
    Paint primaryPaint,
    Paint secondaryPaint,
  ) {
    final outerPad = (slotWidth * 0.14).clamp(1.0, 8.0);
    final innerGap = (slotWidth * 0.08).clamp(1.0, 4.0);
    final barWidth = ((slotWidth - 2 * outerPad - innerGap) / 2).clamp(1.5, 22.0);
    final totalPairWidth = barWidth * 2 + innerGap;
    final startX = slotLeft + (slotWidth - totalPairWidth) / 2;
    final radius = Radius.circular((barWidth / 2).clamp(1.0, 4.0));

    final h1 = _barHeight(p.primary, plot.height);
    if (h1 > 0) {
      final rect = Rect.fromLTWH(startX, plot.bottom - h1, barWidth, h1);
      canvas.drawRRect(RRect.fromRectAndCorners(rect, topLeft: radius, topRight: radius), primaryPaint);
    }

    final h2 = _barHeight(p.secondary, plot.height);
    if (h2 > 0) {
      final rect = Rect.fromLTWH(startX + barWidth + innerGap, plot.bottom - h2, barWidth, h2);
      canvas.drawRRect(RRect.fromRectAndCorners(rect, topLeft: radius, topRight: radius), secondaryPaint);
    }
  }

  void _paintStackedSlot(
    Canvas canvas,
    Rect plot,
    double slotLeft,
    double slotWidth,
    TimeSeriesBarPoint p,
    Paint primaryPaint,
    Paint secondaryPaint,
  ) {
    final barWidth = (slotWidth * 0.62).clamp(2.5, 30.0);
    final x = slotLeft + (slotWidth - barWidth) / 2;
    final radius = Radius.circular((barWidth / 2).clamp(1.5, 5.0));

    var hPrimary = _barHeight(p.primary, plot.height);
    var hSecondary = _barHeight(p.secondary, plot.height);
    if (hPrimary + hSecondary > plot.height) {
      final scale = plot.height / (hPrimary + hSecondary);
      hPrimary *= scale;
      hSecondary *= scale;
    }

    if (hPrimary > 0 && hSecondary > 0) {
      final lower = Rect.fromLTWH(x, plot.bottom - hPrimary, barWidth, hPrimary);
      canvas.drawRect(lower, primaryPaint);
      final upper = Rect.fromLTWH(x, plot.bottom - hPrimary - hSecondary, barWidth, hSecondary);
      canvas.drawRRect(RRect.fromRectAndCorners(upper, topLeft: radius, topRight: radius), secondaryPaint);
    } else if (hPrimary > 0) {
      final rect = Rect.fromLTWH(x, plot.bottom - hPrimary, barWidth, hPrimary);
      canvas.drawRRect(RRect.fromRectAndCorners(rect, topLeft: radius, topRight: radius), primaryPaint);
    } else if (hSecondary > 0) {
      final rect = Rect.fromLTWH(x, plot.bottom - hSecondary, barWidth, hSecondary);
      canvas.drawRRect(RRect.fromRectAndCorners(rect, topLeft: radius, topRight: radius), secondaryPaint);
    }
  }

  double _barHeight(double value, double plotHeight) {
    if (value <= 0 || axisMax <= 0 || progress <= 0) return 0;
    final raw = (value / axisMax).clamp(0.0, 1.0) * plotHeight * progress;
    return progress > 0.05 ? math.max(1.5, raw) : raw;
  }

  void _paintXAxisLabels(Canvas canvas, Size size, Rect plot, double slotWidth) {
    var maxLabelWidth = 0.0;
    for (final p in points) {
      if (p.axisLabel.isEmpty) continue;
      final tp = _TimeSeriesMetrics._measure(p.axisLabel, axisStyle, textScaler);
      if (tp.width > maxLabelWidth) maxLabelWidth = tp.width;
    }
    if (maxLabelWidth <= 0) return;

    final minPitch = maxLabelWidth + 10.0;
    final step = math.max(1, (minPitch / slotWidth).ceil());
    final labelY = plot.bottom + 6;
    var lastRight = double.negativeInfinity;

    for (var i = 0; i < points.length; i += step) {
      final label = points[i].axisLabel;
      if (label.isEmpty) continue;
      final tp = _TimeSeriesMetrics._measure(label, axisStyle, textScaler);
      // The plot has a margin on both sides, so an end label may stick out a little: keeping every
      // label centred keeps the steps even.
      final centerX = plot.left + (i + 0.5) * slotWidth;
      final x = math.max(0.0, math.min(centerX - tp.width / 2, size.width - tp.width));
      if (x < lastRight + 6.0) continue;
      tp.paint(canvas, Offset(x, labelY));
      lastRight = x + tp.width;
    }
  }

  @override
  bool shouldRepaint(covariant _TimeSeriesBarPainter oldDelegate) =>
      points != oldDelegate.points ||
      style != oldDelegate.style ||
      primaryColor != oldDelegate.primaryColor ||
      secondaryColor != oldDelegate.secondaryColor ||
      gridColor != oldDelegate.gridColor ||
      highlightColor != oldDelegate.highlightColor ||
      axisStyle != oldDelegate.axisStyle ||
      textScaler != oldDelegate.textScaler ||
      axisMax != oldDelegate.axisMax ||
      progress != oldDelegate.progress ||
      selectedIndex != oldDelegate.selectedIndex;
}

/// One ranked entry rendered by [HorizontalBarChart].
class HorizontalBarItem {
  const HorizontalBarItem({
    required this.label,
    required this.value,
    required this.valueText,
    required this.tooltip,
    this.leading,
  });

  final String label;
  final double value;
  final String valueText;
  final String tooltip;
  final Widget? leading;
}

/// Ranked horizontal bar chart rendered with [CustomPainter] bars and interactive value readouts.
class HorizontalBarChart extends StatefulWidget {
  const HorizontalBarChart({
    super.key,
    required this.items,
    required this.barColor,
    required this.semanticsLabel,
    this.animationKey,
  });

  final List<HorizontalBarItem> items;
  final Color barColor;
  final String semanticsLabel;
  final Object? animationKey;

  @override
  State<HorizontalBarChart> createState() => _HorizontalBarChartState();
}

class _HorizontalBarChartState extends State<HorizontalBarChart> with SingleTickerProviderStateMixin {
  late final AnimationController _controller;
  late final CurvedAnimation _progress;
  var _started = false;
  int? _tappedIndex;
  int? _hoveredIndex;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 420));
    _progress = CurvedAnimation(parent: _controller, curve: Curves.easeOutCubic);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final disable = MediaQuery.disableAnimationsOf(context);
    if (!_started) {
      _started = true;
      if (disable) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else if (disable && _controller.isAnimating) {
      _controller.value = 1.0;
    }
  }

  @override
  void didUpdateWidget(covariant HorizontalBarChart oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.animationKey != oldWidget.animationKey) {
      _tappedIndex = null;
      _hoveredIndex = null;
      if (MediaQuery.disableAnimationsOf(context)) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else {
      if (_tappedIndex != null && _tappedIndex! >= widget.items.length) _tappedIndex = null;
      if (_hoveredIndex != null && _hoveredIndex! >= widget.items.length) _hoveredIndex = null;
    }
  }

  @override
  void dispose() {
    _progress.dispose();
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final maxVal = widget.items.fold<double>(0, (m, item) => item.value > m ? item.value : m);
    final activeIndex = _hoveredIndex ?? _tappedIndex;
    final activeItem = activeIndex != null && activeIndex < widget.items.length ? widget.items[activeIndex] : null;

    return Semantics(
      label: widget.semanticsLabel,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (activeItem != null) ...[
            _ChartReadout(text: activeItem.tooltip),
            const SizedBox(height: 10),
          ],
          AnimatedBuilder(
            animation: _progress,
            builder: (context, _) => Column(
              children: [
                for (var i = 0; i < widget.items.length; i++)
                  _buildRow(context, theme, scheme, widget.items[i], i, maxVal, activeIndex == i),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildRow(
    BuildContext context,
    ThemeData theme,
    ColorScheme scheme,
    HorizontalBarItem item,
    int index,
    double maxVal,
    bool highlighted,
  ) {
    final fraction = maxVal > 0 ? (item.value / maxVal).clamp(0.0, 1.0) : 0.0;
    return MouseRegion(
      onEnter: (_) => setState(() => _hoveredIndex = index),
      onExit: (_) {
        if (_hoveredIndex == index) setState(() => _hoveredIndex = null);
      },
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => _tappedIndex = _tappedIndex == index ? null : index),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 6),
          decoration: BoxDecoration(
            color: highlighted ? scheme.primary.withValues(alpha: 0.08) : null,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  if (item.leading != null) ...[
                    item.leading!,
                    const SizedBox(width: 8),
                  ],
                  Expanded(
                    child: Text(
                      item.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodyMedium,
                    ),
                  ),
                  const SizedBox(width: 8),
                  ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 140),
                    child: Text(
                      item.valueText,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      textAlign: TextAlign.end,
                      style: theme.textTheme.labelMedium?.copyWith(color: scheme.onSurfaceVariant),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 5),
              SizedBox(
                height: 8,
                width: double.infinity,
                child: CustomPaint(
                  painter: _HorizontalBarPainter(
                    fraction: fraction,
                    progress: _progress.value,
                    barColor: widget.barColor,
                    trackColor: scheme.surfaceContainerHighest,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _HorizontalBarPainter extends CustomPainter {
  const _HorizontalBarPainter({
    required this.fraction,
    required this.progress,
    required this.barColor,
    required this.trackColor,
  });

  final double fraction;
  final double progress;
  final Color barColor;
  final Color trackColor;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 0 || size.height <= 0) return;
    final radius = Radius.circular(size.height / 2);
    final trackRect = Offset.zero & size;
    canvas.drawRRect(RRect.fromRectAndRadius(trackRect, radius), Paint()..color = trackColor);

    if (fraction <= 0 || progress <= 0) return;
    final rawWidth = size.width * fraction * progress;
    final barWidth = (progress > 0.05 ? math.max(4.0, rawWidth) : rawWidth).clamp(0.0, size.width);
    final barRect = Rect.fromLTWH(0, 0, barWidth, size.height);
    canvas.drawRRect(RRect.fromRectAndRadius(barRect, radius), Paint()..color = barColor);
  }

  @override
  bool shouldRepaint(covariant _HorizontalBarPainter oldDelegate) =>
      fraction != oldDelegate.fraction ||
      progress != oldDelegate.progress ||
      barColor != oldDelegate.barColor ||
      trackColor != oldDelegate.trackColor;
}

/// One slice in [DonutChart].
class DonutSlice {
  const DonutSlice({
    required this.label,
    required this.count,
    required this.color,
    required this.legendText,
  });

  final String label;
  final int count;
  final Color color;
  final String legendText;
}

/// Interactive donut chart drawn with [CustomPainter] paired with a numeric text legend.
class DonutChart extends StatefulWidget {
  const DonutChart({
    super.key,
    required this.slices,
    required this.centerTotalText,
    required this.centerSubtitle,
    required this.semanticsLabel,
    this.animationKey,
  });

  final List<DonutSlice> slices;
  final String centerTotalText;
  final String centerSubtitle;
  final String semanticsLabel;
  final Object? animationKey;

  @override
  State<DonutChart> createState() => _DonutChartState();
}

class _DonutChartState extends State<DonutChart> with SingleTickerProviderStateMixin {
  static const _diameter = 156.0;
  static const _strokeWidth = 22.0;

  late final AnimationController _controller;
  late final CurvedAnimation _progress;
  var _started = false;
  int? _tappedIndex;
  int? _hoveredIndex;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 450));
    _progress = CurvedAnimation(parent: _controller, curve: Curves.easeOutCubic);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final disable = MediaQuery.disableAnimationsOf(context);
    if (!_started) {
      _started = true;
      if (disable) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else if (disable && _controller.isAnimating) {
      _controller.value = 1.0;
    }
  }

  @override
  void didUpdateWidget(covariant DonutChart oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.animationKey != oldWidget.animationKey) {
      _tappedIndex = null;
      _hoveredIndex = null;
      if (MediaQuery.disableAnimationsOf(context)) {
        _controller.value = 1.0;
      } else {
        _controller.forward(from: 0.0);
      }
    } else {
      if (_tappedIndex != null && _tappedIndex! >= widget.slices.length) _tappedIndex = null;
      if (_hoveredIndex != null && _hoveredIndex! >= widget.slices.length) _hoveredIndex = null;
    }
  }

  @override
  void dispose() {
    _progress.dispose();
    _controller.dispose();
    super.dispose();
  }

  int? _hitSlice(Offset pos) {
    final total = widget.slices.fold<int>(0, (a, s) => a + s.count);
    if (total <= 0) return null;
    const center = Offset(_diameter / 2, _diameter / 2);
    final dx = pos.dx - center.dx;
    final dy = pos.dy - center.dy;
    final dist = math.sqrt(dx * dx + dy * dy);
    const outerR = _diameter / 2;
    const innerR = outerR - _strokeWidth - 8;
    if (dist < innerR || dist > outerR + 6) return null;

    var angle = math.atan2(dy, dx) + math.pi / 2;
    if (angle < 0) angle += 2 * math.pi;

    var cursor = 0.0;
    for (var i = 0; i < widget.slices.length; i++) {
      final sweep = (widget.slices[i].count / total) * 2 * math.pi;
      if (angle >= cursor && angle < cursor + sweep) return i;
      cursor += sweep;
    }
    return widget.slices.length - 1;
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final textScale = MediaQuery.textScalerOf(context).scale(1.0);
    final activeIndex = _hoveredIndex ?? _tappedIndex;
    final activeSlice = activeIndex != null && activeIndex < widget.slices.length ? widget.slices[activeIndex] : null;

    final donut = Semantics(
      label: widget.semanticsLabel,
      excludeSemantics: true,
      child: MouseRegion(
        onHover: (event) {
          final idx = _hitSlice(event.localPosition);
          if (idx != _hoveredIndex) setState(() => _hoveredIndex = idx);
        },
        onExit: (_) {
          if (_hoveredIndex != null) setState(() => _hoveredIndex = null);
        },
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTapUp: (details) {
            final idx = _hitSlice(details.localPosition);
            setState(() => _tappedIndex = idx == null || idx == _tappedIndex ? null : idx);
          },
          child: SizedBox(
            width: _diameter,
            height: _diameter,
            child: Stack(
              alignment: Alignment.center,
              children: [
                AnimatedBuilder(
                  animation: _progress,
                  builder: (context, _) => CustomPaint(
                    size: const Size.square(_diameter),
                    painter: _DonutPainter(
                      slices: widget.slices,
                      trackColor: scheme.surfaceContainerHighest,
                      strokeWidth: _strokeWidth,
                      progress: _progress.value,
                      selectedIndex: activeIndex,
                    ),
                  ),
                ),
                SizedBox(
                  width: _diameter - _strokeWidth * 2 - 14,
                  height: _diameter - _strokeWidth * 2 - 14,
                  child: FittedBox(
                    fit: BoxFit.scaleDown,
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          activeSlice != null ? '${activeSlice.count}' : widget.centerTotalText,
                          style: theme.textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w600),
                        ),
                        Text(
                          activeSlice != null ? activeSlice.label : widget.centerSubtitle,
                          style: theme.textTheme.labelSmall?.copyWith(color: scheme.onSurfaceVariant),
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );

    final legend = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (var i = 0; i < widget.slices.length; i++)
          _buildLegendItem(theme, scheme, widget.slices[i], i, activeIndex == i),
      ],
    );

    return LayoutBuilder(
      builder: (context, constraints) {
        final sideBySide = constraints.maxWidth >= 380 && textScale < 1.5;
        if (sideBySide) {
          return Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              donut,
              const SizedBox(width: 24),
              Expanded(child: legend),
            ],
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Center(child: donut),
            const SizedBox(height: 16),
            legend,
          ],
        );
      },
    );
  }

  Widget _buildLegendItem(ThemeData theme, ColorScheme scheme, DonutSlice slice, int index, bool highlighted) {
    return MouseRegion(
      onEnter: (_) => setState(() => _hoveredIndex = index),
      onExit: (_) {
        if (_hoveredIndex == index) setState(() => _hoveredIndex = null);
      },
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => setState(() => _tappedIndex = _tappedIndex == index ? null : index),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
          decoration: BoxDecoration(
            color: highlighted ? scheme.primary.withValues(alpha: 0.08) : null,
            borderRadius: BorderRadius.circular(8),
          ),
          child: Row(
            children: [
              Container(
                width: 10,
                height: 10,
                decoration: BoxDecoration(color: slice.color, shape: BoxShape.circle),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  slice.legendText,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: highlighted ? FontWeight.w600 : FontWeight.normal,
                  ),
                  softWrap: true,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _DonutPainter extends CustomPainter {
  const _DonutPainter({
    required this.slices,
    required this.trackColor,
    required this.strokeWidth,
    required this.progress,
    required this.selectedIndex,
  });

  final List<DonutSlice> slices;
  final Color trackColor;
  final double strokeWidth;
  final double progress;
  final int? selectedIndex;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.width <= 0 || size.height <= 0) return;
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (math.min(size.width, size.height) - strokeWidth - 6) / 2;
    if (radius <= 0) return;

    final trackPaint = Paint()
      ..color = trackColor
      ..style = PaintingStyle.stroke
      ..strokeWidth = strokeWidth;
    canvas.drawCircle(center, radius, trackPaint);

    final total = slices.fold<int>(0, (a, s) => a + s.count);
    if (total <= 0 || progress <= 0) return;

    final totalSweep = 2 * math.pi * progress;
    final gap = slices.length > 1 ? 0.03 : 0.0;
    final rect = Rect.fromCircle(center: center, radius: radius);
    var startAngle = -math.pi / 2;

    for (var i = 0; i < slices.length; i++) {
      final slice = slices[i];
      if (slice.count <= 0) continue;
      final fullSliceSweep = (slice.count / total) * totalSweep;
      final drawSweep = math.max(0.015, fullSliceSweep - gap);
      final isSelected = selectedIndex == i;
      final paint = Paint()
        ..color = slice.color
        ..style = PaintingStyle.stroke
        ..strokeWidth = isSelected ? strokeWidth + 4 : strokeWidth
        ..strokeCap = StrokeCap.butt;
      canvas.drawArc(rect, startAngle + gap / 2, math.min(drawSweep, fullSliceSweep), false, paint);
      startAngle += fullSliceSweep;
    }
  }

  @override
  bool shouldRepaint(covariant _DonutPainter oldDelegate) =>
      slices != oldDelegate.slices ||
      trackColor != oldDelegate.trackColor ||
      strokeWidth != oldDelegate.strokeWidth ||
      progress != oldDelegate.progress ||
      selectedIndex != oldDelegate.selectedIndex;
}
