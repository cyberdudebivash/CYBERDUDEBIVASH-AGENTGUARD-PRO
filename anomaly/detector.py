# anomaly/detector.py
# Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.

import torch
import torch.nn as nn
from torch_geometric.nn import SAGEConv
from torch_geometric.data import Data

class GNNAnomalyDetector(nn.Module):
    def __init__(self, in_channels=3, hidden_channels=64, out_channels=32):
        super().__init__()
        self.conv1 = SAGEConv(in_channels, hidden_channels)
        self.conv2 = SAGEConv(hidden_channels, out_channels)
        self.fc = nn.Linear(out_channels, 1)

    def forward(self, data):
        x, edge_index = data.x, data.edge_index
        x = torch.relu(self.conv1(x, edge_index))
        x = torch.relu(self.conv2(x, edge_index))
        x = torch.mean(x, dim=0)
        return torch.sigmoid(self.fc(x))

def detect_anomaly(events):
    # Build graph: Example static for demo; dynamic in prod
    x = torch.tensor([[e.latency, e.freq, e.entropy] for e in events], dtype=torch.float)
    edge_index = torch.tensor([[0, 1], [1, 0]], dtype=torch.long).t().contiguous()  # Example edges
    data = Data(x=x, edge_index=edge_index)
    
    model = GNNAnomalyDetector()
    model.load_state_dict(torch.load('models/gnn.pth'))  # Train/save offline
    model.eval()
    score = model(data)
    return score.item() > 0.8  # Anomaly threshold