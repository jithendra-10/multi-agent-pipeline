import { type Request, type Response } from 'express'
import { ItemModel } from '../models/item'

export function getItem () {
  return async (req: Request, res: Response) => {
    const uid = req.body.UserId
    const item = await ItemModel.findOne({ where: { id: req.params.id, UserId: uid } })
    res.json({ status: 'success', data: item })
  }
}
