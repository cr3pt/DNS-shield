# Client pattern dispatch

Reuse the lowercase pattern for both MAC and hostname prefix checks. IP and CIDR matching, original pattern values, case handling and group ranking are unchanged. This removes one redundant normalization for non-MAC patterns; no measured performance gain is claimed.
